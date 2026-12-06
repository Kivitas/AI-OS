from __future__ import annotations

import json
import time
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field

from aios.core.errors import InternalError, NotFoundError, UsageError
from aios.core.models import utc_now_iso
from aios.kernel.memory_index import EmbeddingProvider, MemoryIndex
from aios.store.sqlite_store import SQLiteStore


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


class MemoryManager:
    """Persistent key-value (with TTL) and episodic memory manager backed by SQLiteStore."""

    def __init__(
        self,
        store: SQLiteStore,
        embedder: Optional[EmbeddingProvider] = None,
    ) -> None:
        self.store = store
        self.index = MemoryIndex(store, embedder=embedder)

    def set_kv(
        self,
        namespace: str,
        key: str,
        value: Any,
        agent_id: str = "root",
        ttl_seconds: Optional[float] = None,
    ) -> dict[str, Any]:
        if not namespace or not key:
            raise UsageError("Both namespace and key must be non-empty strings.")

        try:
            value_json = json.dumps(value)
        except (TypeError, ValueError) as exc:
            raise UsageError(f"Memory value must be JSON-serializable: {exc}") from exc

        now_iso = utc_now_iso()
        expires_at: Optional[float] = (
            time.time() + float(ttl_seconds) if ttl_seconds is not None else None
        )

        with self.store.transaction(immediate=True):
            self.store.execute(
                """
                INSERT INTO memory_kv (
                    namespace, key, value_json, agent_id, expires_at, created_at, updated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(namespace, key) DO UPDATE SET
                    value_json = excluded.value_json,
                    agent_id = excluded.agent_id,
                    expires_at = excluded.expires_at,
                    updated_at = excluded.updated_at
                """,
                (namespace, key, value_json, agent_id, expires_at, now_iso, now_iso),
            )
            row = self.store.fetchone(
                """
                SELECT namespace, key, value_json, agent_id, expires_at, created_at, updated_at
                FROM memory_kv
                WHERE namespace = ? AND key = ?
                """,
                (namespace, key),
            )
            if row is None:
                raise InternalError("Failed to read back stored memory_kv entry.")
            self.index.index_kv(
                namespace=namespace,
                key=key,
                value=value,
                agent_id=agent_id,
                updated_at=now_iso,
            )

        return self._row_to_kv_dict(row)

    def get_kv(self, namespace: str, key: str) -> dict[str, Any]:
        row = self.store.fetchone(
            """
            SELECT namespace, key, value_json, agent_id, expires_at, created_at, updated_at
            FROM memory_kv
            WHERE namespace = ? AND key = ?
            """,
            (namespace, key),
        )
        if row is None:
            raise NotFoundError(
                f"Memory entry not found: {namespace}/{key}",
                details={"namespace": namespace, "key": key},
            )

        expires_at = row["expires_at"]
        if expires_at is not None and float(expires_at) <= time.time():
            with self.store.transaction(immediate=True):
                self.store.execute(
                    "DELETE FROM memory_kv WHERE namespace = ? AND key = ?",
                    (namespace, key),
                )
                self.index.delete_kv(namespace, key)
            raise NotFoundError(
                f"Memory entry expired: {namespace}/{key}",
                details={"namespace": namespace, "key": key, "expired": True},
            )

        return self._row_to_kv_dict(row)

    def delete_kv(self, namespace: str, key: str) -> bool:
        with self.store.transaction(immediate=True):
            cursor = self.store.execute(
                "DELETE FROM memory_kv WHERE namespace = ? AND key = ?",
                (namespace, key),
            )
            self.index.delete_kv(namespace, key)
            return cursor.rowcount > 0

    def _purge_expired_kv(self) -> None:
        now_ts = time.time()
        expired_rows = self.store.fetchall(
            "SELECT namespace, key FROM memory_kv WHERE expires_at IS NOT NULL AND expires_at <= ?",
            (now_ts,),
        )
        if not expired_rows:
            return
        with self.store.transaction(immediate=True):
            self.store.execute(
                "DELETE FROM memory_kv WHERE expires_at IS NOT NULL AND expires_at <= ?",
                (now_ts,),
            )
            for row in expired_rows:
                self.index.delete_kv(str(row["namespace"]), str(row["key"]))

    def list_kv(
        self,
        namespace: Optional[str] = None,
        prefix: Optional[str] = None,
        search: Optional[str] = None,
        limit: int = 100,
    ) -> list[dict[str, Any]]:
        if limit < 0:
            raise UsageError("limit must be non-negative.")

        now_ts = time.time()
        self._purge_expired_kv()

        conditions: list[str] = ["(expires_at IS NULL OR expires_at > ?)"]
        params: list[Any] = [now_ts]

        if namespace is not None:
            conditions.append("namespace = ?")
            params.append(namespace)

        if prefix is not None:
            conditions.append("key LIKE ? ESCAPE '\\'")
            params.append(f"{_escape_like(prefix)}%")

        if search is not None and search != "":
            escaped = f"%{_escape_like(search)}%"
            conditions.append("(key LIKE ? ESCAPE '\\' OR value_json LIKE ? ESCAPE '\\')")
            params.extend([escaped, escaped])

        where_clause = " AND ".join(conditions)
        sql = f"""
            SELECT namespace, key, value_json, agent_id, expires_at, created_at, updated_at
            FROM memory_kv
            WHERE {where_clause}
            ORDER BY namespace ASC, key ASC
            LIMIT ?
        """
        params.append(limit)
        rows = self.store.fetchall(sql, params)
        return [self._row_to_kv_dict(row) for row in rows]

    def add_episode(
        self,
        agent_id: str,
        kind: str,
        summary: str,
        tags: Optional[list[str]] = None,
        data: Optional[dict[str, Any]] = None,
    ) -> dict[str, Any]:
        if not agent_id or not kind:
            raise UsageError("Both agent_id and kind must be non-empty strings.")

        tags_list = list(tags) if tags is not None else []
        data_dict = dict(data) if data is not None else {}

        try:
            tags_json = json.dumps(tags_list)
            data_json = json.dumps(data_dict)
        except (TypeError, ValueError) as exc:
            raise UsageError(f"Episode tags/data must be JSON-serializable: {exc}") from exc

        created_at = utc_now_iso()
        with self.store.transaction(immediate=True):
            cursor = self.store.execute(
                """
                INSERT INTO episodes (agent_id, kind, summary, tags_json, data_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (agent_id, kind, summary, tags_json, data_json, created_at),
            )
            episode_id = int(cursor.lastrowid)
            self.index.index_episode(
                episode_id=episode_id,
                agent_id=agent_id,
                kind=kind,
                summary=summary,
                tags=tags_list,
                data=data_dict,
                updated_at=created_at,
            )

        return {
            "id": episode_id,
            "agent_id": agent_id,
            "kind": kind,
            "summary": summary,
            "tags": tags_list,
            "data": data_dict,
            "created_at": created_at,
        }

    def list_episodes(
        self,
        agent_id: Optional[str] = None,
        kind: Optional[str] = None,
        tag: Optional[str] = None,
        search: Optional[str] = None,
        since: Optional[str] = None,
        limit: int = 50,
    ) -> list[dict[str, Any]]:
        if limit < 0:
            raise UsageError("limit must be non-negative.")

        conditions: list[str] = []
        params: list[Any] = []
        join_clause = ""

        if tag is not None:
            join_clause = "INNER JOIN episode_tags et ON et.episode_id = e.id"
            conditions.append("et.tag = ?")
            params.append(tag)

        if agent_id is not None:
            conditions.append("e.agent_id = ?")
            params.append(agent_id)
        if kind is not None:
            conditions.append("e.kind = ?")
            params.append(kind)
        if since is not None:
            conditions.append("e.created_at >= ?")
            params.append(since)
        if search is not None and search != "":
            escaped = f"%{_escape_like(search)}%"
            conditions.append(
                "(e.summary LIKE ? ESCAPE '\\' OR e.data_json LIKE ? ESCAPE '\\' OR e.tags_json LIKE ? ESCAPE '\\')"
            )
            params.extend([escaped, escaped, escaped])

        where_clause = f"WHERE {' AND '.join(conditions)}" if conditions else ""
        sql = f"""
            SELECT e.id, e.agent_id, e.kind, e.summary, e.tags_json, e.data_json, e.created_at
            FROM episodes e
            {join_clause}
            {where_clause}
            ORDER BY e.id DESC
            LIMIT ?
        """
        params.append(limit)
        rows = self.store.fetchall(sql, params)
        results = [self._row_to_episode_dict(row) for row in rows]

        # Fallback for pre-existing legacy rows that might not yet be in episode_tags
        if tag is not None and not results and limit > 0:
            unindexed = self.store.fetchall(
                """
                SELECT e.id, e.agent_id, e.kind, e.summary, e.tags_json, e.data_json, e.created_at
                FROM episodes e
                WHERE e.tags_json != '[]'
                  AND NOT EXISTS (SELECT 1 FROM episode_tags et WHERE et.episode_id = e.id)
                ORDER BY e.id DESC
                """
            )
            if unindexed:
                with self.store.transaction(immediate=True):
                    for urow in unindexed:
                        try:
                            u_tags = json.loads(urow["tags_json"])
                        except Exception:
                            u_tags = []
                        if isinstance(u_tags, list):
                            for utag in {str(t) for t in u_tags if str(t)}:
                                self.store.execute(
                                    "INSERT OR IGNORE INTO episode_tags (episode_id, tag) VALUES (?, ?)",
                                    (int(urow["id"]), utag),
                                )
                rows = self.store.fetchall(sql, params)
                results = [self._row_to_episode_dict(row) for row in rows]

        return results

    def recall(
        self,
        query: str,
        namespace: Optional[str] = None,
        agent_id: Optional[str] = None,
        scope: str = "all",
        limit: int = 10,
        policy: Optional[Any] = None,
        caller_agent_id: str = "root",
    ) -> dict[str, Any]:
        if not query or not query.strip():
            raise UsageError("query must be a non-empty string.")
        if scope not in ("all", "episodes", "kv"):
            raise UsageError("scope must be one of: all, episodes, kv.")
        if limit < 0:
            raise UsageError("limit must be non-negative.")

        check_ns_fn = getattr(policy, "check_memory_namespace", None)
        if namespace is not None and callable(check_ns_fn):
            check_ns_fn(caller_agent_id, namespace)

        self._purge_expired_kv()
        if limit == 0:
            return {
                "query": query,
                "scope": scope,
                "namespace": namespace,
                "agent_id": agent_id,
                "fts5_enabled": self.index.fts5_available,
                "count": 0,
                "results": [],
            }

        candidate_limit = max(limit * 5, 50)
        candidates = self.index.recall_candidates(
            query,
            scope=scope,
            namespace=namespace,
            agent_id=agent_id,
            candidate_limit=candidate_limit,
        )

        # Batch fetch payloads for episode and kv candidates
        ep_ids = [int(c["doc_id"]) for c in candidates if c["kind"] == "episode"]
        kv_keys = [self.index.parse_kv_doc_id(c["doc_id"]) for c in candidates if c["kind"] == "kv"]

        episodes_by_id: dict[str, dict[str, Any]] = {}
        if ep_ids:
            placeholders = ",".join("?" for _ in ep_ids)
            ep_rows = self.store.fetchall(
                f"""
                SELECT id, agent_id, kind, summary, tags_json, data_json, created_at
                FROM episodes
                WHERE id IN ({placeholders})
                """,
                ep_ids,
            )
            for row in ep_rows:
                episodes_by_id[str(row["id"])] = self._row_to_episode_dict(row)

        kv_by_doc_id: dict[str, dict[str, Any]] = {}
        if kv_keys:
            now_ts = time.time()
            # Filter by namespace / key pairs
            pair_clauses = " OR ".join("(namespace = ? AND key = ?)" for _ in kv_keys)
            pair_params: list[Any] = []
            for ns, k in kv_keys:
                pair_params.extend([ns, k])
            kv_rows = self.store.fetchall(
                f"""
                SELECT namespace, key, value_json, agent_id, expires_at, created_at, updated_at
                FROM memory_kv
                WHERE ({pair_clauses}) AND (expires_at IS NULL OR expires_at > ?)
                """,
                [*pair_params, now_ts],
            )
            for row in kv_rows:
                doc_id = self.index.kv_doc_id(str(row["namespace"]), str(row["key"]))
                kv_by_doc_id[doc_id] = self._row_to_kv_dict(row)

        results: list[dict[str, Any]] = []
        for cand in candidates:
            if cand["kind"] == "episode":
                payload = episodes_by_id.get(cand["doc_id"])
                if payload is None:
                    continue
                if namespace is not None:
                    # Episodes do not have KV namespaces, so when filtering to a specific KV namespace
                    # via scope='all' or 'episodes', only match if scope=='episodes' or namespace is None.
                    if scope == "all":
                        continue
            else:
                payload = kv_by_doc_id.get(cand["doc_id"])
                if payload is None:
                    continue
                if callable(check_ns_fn) and caller_agent_id != "root":
                    try:
                        check_ns_fn(caller_agent_id, payload["namespace"])
                    except Exception:
                        continue

            results.append(
                {
                    "type": cand["kind"],
                    "score": round(float(cand["score"]), 8),
                    "bm25_rank": cand["bm25_rank"],
                    "vector_rank": cand["vector_rank"],
                    "vector_similarity": cand["vector_similarity"],
                    "item": payload,
                }
            )
            if len(results) >= limit:
                break

        return {
            "query": query,
            "scope": scope,
            "namespace": namespace,
            "agent_id": agent_id,
            "fts5_enabled": self.index.fts5_available,
            "count": len(results),
            "results": results,
        }

    def compact_episodes(
        self,
        agent_id: str,
        kind: Optional[str] = None,
        keep_recent: int = 5,
        max_batch: int = 50,
    ) -> dict[str, Any]:
        if not agent_id:
            raise UsageError("agent_id must be a non-empty string.")
        if keep_recent < 0:
            raise UsageError("keep_recent must be non-negative.")
        if max_batch <= 0:
            raise UsageError("max_batch must be positive.")

        conditions = ["agent_id = ?", "kind != 'compaction_summary'"]
        params: list[Any] = [agent_id]
        if kind is not None:
            conditions.append("kind = ?")
            params.append(kind)

        where_clause = " AND ".join(conditions)
        all_rows = self.store.fetchall(
            f"""
            SELECT id, agent_id, kind, summary, tags_json, data_json, created_at
            FROM episodes
            WHERE {where_clause}
            ORDER BY id DESC
            """,
            params,
        )

        if len(all_rows) <= keep_recent:
            return {
                "agent_id": agent_id,
                "kind": kind,
                "compacted_count": 0,
                "kept_count": len(all_rows),
                "summary_episode": None,
            }

        older_desc = all_rows[keep_recent:]
        # Compact oldest episodes first (ascending chronological/id order) up to max_batch
        batch_rows = list(reversed(older_desc))[:max_batch]
        if not batch_rows:
            return {
                "agent_id": agent_id,
                "kind": kind,
                "compacted_count": 0,
                "kept_count": min(len(all_rows), keep_recent),
                "summary_episode": None,
            }

        compacted_ids: list[int] = []
        unique_tags: set[str] = set()
        kinds_seen: set[str] = set()
        fact_items: list[dict[str, Any]] = []
        summary_lines: list[str] = []

        for row in batch_rows:
            eid = int(row["id"])
            ep_kind = str(row["kind"])
            ep_summary = str(row["summary"]).strip()
            compacted_ids.append(eid)
            kinds_seen.add(ep_kind)
            try:
                tags = json.loads(row["tags_json"])
            except Exception:
                tags = []
            if isinstance(tags, list):
                for t in tags:
                    if str(t):
                        unique_tags.add(str(t))
            try:
                ep_data = json.loads(row["data_json"])
            except Exception:
                ep_data = {}

            if ep_summary:
                summary_lines.append(f"[{ep_kind}#{eid}] {ep_summary}")
            fact_items.append(
                {
                    "id": eid,
                    "kind": ep_kind,
                    "summary": ep_summary,
                    "created_at": str(row["created_at"]),
                    "data": ep_data if isinstance(ep_data, dict) else {},
                }
            )

        first_created = str(batch_rows[0]["created_at"])
        last_created = str(batch_rows[-1]["created_at"])
        sorted_tags = sorted(unique_tags | {"compaction"})
        joined_snippets = "; ".join(summary_lines[:10])
        if len(summary_lines) > 10:
            joined_snippets += f"; ... (+{len(summary_lines) - 10} more)"
        compacted_summary = (
            f"Compacted {len(compacted_ids)} episodes ({first_created} .. {last_created}): "
            f"{joined_snippets}"
        )
        compacted_data = {
            "compacted_count": len(compacted_ids),
            "compacted_ids": compacted_ids,
            "source_kinds": sorted(kinds_seen),
            "from_created_at": first_created,
            "to_created_at": last_created,
            "facts": fact_items,
        }

        with self.store.transaction(immediate=True):
            placeholders = ",".join("?" for _ in compacted_ids)
            self.store.execute(
                f"DELETE FROM episodes WHERE id IN ({placeholders})",
                compacted_ids,
            )
            self.index.delete_episodes(compacted_ids)
            summary_episode = self.add_episode(
                agent_id=agent_id,
                kind="compaction_summary",
                summary=compacted_summary,
                tags=sorted_tags,
                data=compacted_data,
            )

        return {
            "agent_id": agent_id,
            "kind": kind,
            "compacted_count": len(compacted_ids),
            "compacted_ids": compacted_ids,
            "kept_count": keep_recent,
            "summary_episode": summary_episode,
        }

    @staticmethod
    def _row_to_kv_dict(row: Any) -> dict[str, Any]:
        return {
            "namespace": row["namespace"],
            "key": row["key"],
            "value": json.loads(row["value_json"]),
            "agent_id": row["agent_id"],
            "expires_at": row["expires_at"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    @staticmethod
    def _row_to_episode_dict(row: Any) -> dict[str, Any]:
        return {
            "id": row["id"],
            "agent_id": row["agent_id"],
            "kind": row["kind"],
            "summary": row["summary"],
            "tags": json.loads(row["tags_json"]),
            "data": json.loads(row["data_json"]),
            "created_at": row["created_at"],
        }


class MemorySetArgs(BaseModel):
    namespace: str = Field(..., description="Memory namespace")
    key: str = Field(..., description="Memory key")
    value: Any = Field(..., description="JSON-serializable value")
    agent_id: Optional[str] = Field(None, description="Owning agent ID")
    ttl_seconds: Optional[float] = Field(None, description="Optional TTL in seconds")


class MemoryGetArgs(BaseModel):
    namespace: str = Field(..., description="Memory namespace")
    key: str = Field(..., description="Memory key")


class MemoryDeleteArgs(BaseModel):
    namespace: str = Field(..., description="Memory namespace")
    key: str = Field(..., description="Memory key")


class MemoryListArgs(BaseModel):
    namespace: Optional[str] = Field(None, description="Filter by namespace")
    prefix: Optional[str] = Field(None, description="Filter keys by prefix")
    search: Optional[str] = Field(None, description="Substring search in key or value")
    limit: int = Field(100, ge=0, description="Maximum entries to return")


class MemoryEpisodeAddArgs(BaseModel):
    agent_id: Optional[str] = Field(None, description="Agent ID")
    kind: str = Field(..., description="Episode kind")
    summary: str = Field(..., description="Episode summary")
    tags: list[str] = Field(default_factory=list, description="Episode tags")
    data: dict[str, Any] = Field(default_factory=dict, description="Structured episode data")


class MemoryEpisodeListArgs(BaseModel):
    agent_id: Optional[str] = Field(None, description="Filter by agent ID")
    kind: Optional[str] = Field(None, description="Filter by episode kind")
    tag: Optional[str] = Field(None, description="Filter by exact tag")
    search: Optional[str] = Field(None, description="Substring search")
    since: Optional[str] = Field(None, description="ISO timestamp lower bound")
    limit: int = Field(50, ge=0, description="Maximum episodes to return")


class MemoryRecallArgs(BaseModel):
    query: str = Field(..., description="Natural language or keyword search query")
    namespace: Optional[str] = Field(None, description="Optional KV namespace filter")
    agent_id: Optional[str] = Field(None, description="Optional owning agent ID filter")
    scope: Literal["all", "episodes", "kv"] = Field("all", description="Memory scope to search")
    limit: int = Field(10, ge=0, description="Maximum ranked results to return")


class MemoryCompactArgs(BaseModel):
    agent_id: Optional[str] = Field(None, description="Agent ID whose episodes to compact")
    kind: Optional[str] = Field(None, description="Optional episode kind filter")
    keep_recent: int = Field(5, ge=0, description="Number of most recent episodes to keep intact")
    max_batch: int = Field(50, ge=1, description="Maximum number of older episodes to compact")


def _resolve_memory_manager(ctx: Any) -> MemoryManager:
    for attr in ("memory", "memory_manager"):
        mgr = getattr(ctx, attr, None)
        if mgr is not None:
            return mgr
    store = getattr(ctx, "store", None)
    if store is not None:
        return MemoryManager(store)
    raise InternalError("MemoryManager is not available in command context.")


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


def _check_namespace_acl(ctx: Any, namespace: str) -> None:
    policy = getattr(ctx, "policy", None)
    check_fn = getattr(policy, "check_memory_namespace", None)
    if callable(check_fn):
        caller_agent = getattr(ctx, "agent_id", "root")
        check_fn(caller_agent, namespace)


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


def register_memory_commands(registry: Any) -> None:
    from aios.kernel.registry import CommandSpec

    def handle_set(ctx: Any, args: MemorySetArgs) -> dict[str, Any]:
        parsed: MemorySetArgs = _coerce_args(args, MemorySetArgs)
        _check_namespace_acl(ctx, parsed.namespace)
        agent_id = _resolve_effective_agent_id(ctx, parsed.agent_id)
        mgr = _resolve_memory_manager(ctx)
        return mgr.set_kv(
            namespace=parsed.namespace,
            key=parsed.key,
            value=parsed.value,
            agent_id=agent_id,
            ttl_seconds=parsed.ttl_seconds,
        )

    def handle_get(ctx: Any, args: MemoryGetArgs) -> dict[str, Any]:
        parsed: MemoryGetArgs = _coerce_args(args, MemoryGetArgs)
        _check_namespace_acl(ctx, parsed.namespace)
        mgr = _resolve_memory_manager(ctx)
        return mgr.get_kv(namespace=parsed.namespace, key=parsed.key)

    def handle_delete(ctx: Any, args: MemoryDeleteArgs) -> dict[str, Any]:
        parsed: MemoryDeleteArgs = _coerce_args(args, MemoryDeleteArgs)
        _check_namespace_acl(ctx, parsed.namespace)
        mgr = _resolve_memory_manager(ctx)
        deleted = mgr.delete_kv(namespace=parsed.namespace, key=parsed.key)
        return {"namespace": parsed.namespace, "key": parsed.key, "deleted": deleted}

    def handle_list(ctx: Any, args: MemoryListArgs) -> list[dict[str, Any]]:
        parsed: MemoryListArgs = _coerce_args(args, MemoryListArgs)
        if parsed.namespace is not None:
            _check_namespace_acl(ctx, parsed.namespace)
        mgr = _resolve_memory_manager(ctx)
        entries = mgr.list_kv(
            namespace=parsed.namespace,
            prefix=parsed.prefix,
            search=parsed.search,
            limit=parsed.limit,
        )
        if parsed.namespace is None:
            policy = getattr(ctx, "policy", None)
            check_fn = getattr(policy, "check_memory_namespace", None)
            caller_agent = getattr(ctx, "agent_id", "root")
            if callable(check_fn) and caller_agent != "root":
                filtered: list[dict[str, Any]] = []
                for item in entries:
                    try:
                        check_fn(caller_agent, item["namespace"])
                        filtered.append(item)
                    except Exception:
                        continue
                return filtered
        return entries

    def handle_episode_add(ctx: Any, args: MemoryEpisodeAddArgs) -> dict[str, Any]:
        parsed: MemoryEpisodeAddArgs = _coerce_args(args, MemoryEpisodeAddArgs)
        agent_id = _resolve_effective_agent_id(ctx, parsed.agent_id)
        mgr = _resolve_memory_manager(ctx)
        return mgr.add_episode(
            agent_id=agent_id,
            kind=parsed.kind,
            summary=parsed.summary,
            tags=parsed.tags,
            data=parsed.data,
        )

    def handle_episode_list(ctx: Any, args: MemoryEpisodeListArgs) -> list[dict[str, Any]]:
        parsed: MemoryEpisodeListArgs = _coerce_args(args, MemoryEpisodeListArgs)
        mgr = _resolve_memory_manager(ctx)
        return mgr.list_episodes(
            agent_id=parsed.agent_id,
            kind=parsed.kind,
            tag=parsed.tag,
            search=parsed.search,
            since=parsed.since,
            limit=parsed.limit,
        )

    def handle_recall(ctx: Any, args: MemoryRecallArgs) -> dict[str, Any]:
        parsed: MemoryRecallArgs = _coerce_args(args, MemoryRecallArgs)
        if parsed.namespace is not None:
            _check_namespace_acl(ctx, parsed.namespace)
        mgr = _resolve_memory_manager(ctx)
        policy = getattr(ctx, "policy", None)
        caller_agent = getattr(ctx, "agent_id", "root")
        return mgr.recall(
            query=parsed.query,
            namespace=parsed.namespace,
            agent_id=parsed.agent_id,
            scope=parsed.scope,
            limit=parsed.limit,
            policy=policy,
            caller_agent_id=caller_agent,
        )

    def handle_compact(ctx: Any, args: MemoryCompactArgs) -> dict[str, Any]:
        parsed: MemoryCompactArgs = _coerce_args(args, MemoryCompactArgs)
        agent_id = _resolve_effective_agent_id(ctx, parsed.agent_id)
        mgr = _resolve_memory_manager(ctx)
        return mgr.compact_episodes(
            agent_id=agent_id,
            kind=parsed.kind,
            keep_recent=parsed.keep_recent,
            max_batch=parsed.max_batch,
        )

    specs = [
        ("memory.set", "Store a key-value memory entry with optional TTL", MemorySetArgs, handle_set, "memory.write", False),
        ("memory.get", "Retrieve a key-value memory entry", MemoryGetArgs, handle_get, "memory.read", True),
        ("memory.delete", "Delete a key-value memory entry", MemoryDeleteArgs, handle_delete, "memory.write", False),
        ("memory.list", "List key-value memory entries", MemoryListArgs, handle_list, "memory.read", True),
        ("memory.episode.add", "Record an episodic memory entry", MemoryEpisodeAddArgs, handle_episode_add, "memory.write", False),
        ("memory.episode.list", "Query episodic memory entries", MemoryEpisodeListArgs, handle_episode_list, "memory.read", True),
        ("memory.recall", "Hybrid FTS5 BM25 + vector cosine RRF recall over episodes and KV memory", MemoryRecallArgs, handle_recall, "memory.read", True),
        ("memory.compact", "Consolidate older episodic memories into a compaction_summary episode", MemoryCompactArgs, handle_compact, "memory.write", False),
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
