from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import re
import threading
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from typing import Any, Iterator, Optional, Sequence

from pydantic import BaseModel, Field

from aios.core.config import AIOSConfig
from aios.core.errors import AIOSError, NotFoundError, ProviderError, UsageError
from aios.core.models import new_id, utc_now_iso
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.providers.anthropic import AnthropicAdapter
from aios.providers.base import ProviderAdapter
from aios.providers.gemini import GeminiAdapter
from aios.providers.models import ChatMessage, ChatResponse, StreamChunk, UsageStats
from aios.providers.openai_compat import OpenAICompatAdapter
from aios.providers.vault import ProviderSecretVault
from aios.store.sqlite_store import SQLiteStore

_VALID_KINDS = frozenset({"openai_compat", "anthropic", "gemini"})
_RELATIVE_SINCE_RE = re.compile(r"^(\d+)([smhdw])$", re.IGNORECASE)


def _load_presets_module() -> Any:
    try:
        from aios.providers import presets as presets_mod

        return presets_mod
    except ImportError:
        return None


def _get_preset(provider_id: str) -> Optional[dict[str, Any]]:
    mod = _load_presets_module()
    if mod is None:
        return None
    fn = getattr(mod, "get_preset", None)
    if callable(fn):
        return fn(provider_id)
    table = getattr(mod, "PROVIDER_PRESETS", None)
    if isinstance(table, dict):
        return table.get(provider_id)
    return None


def _all_presets() -> dict[str, dict[str, Any]]:
    mod = _load_presets_module()
    if mod is None:
        return {}
    table = getattr(mod, "PROVIDER_PRESETS", None)
    if isinstance(table, dict):
        return dict(table)
    return {}


_LOCAL_HOSTNAMES = frozenset({"127.0.0.1", "localhost", "0.0.0.0", "::1"})
_BLOCKED_METADATA_HOSTS = frozenset(
    {
        "169.254.169.254",
        "169.254.170.2",
        "metadata.google.internal",
        "metadata.goog",
    }
)


def _is_local_provider(provider_id: str, base_url: str = "") -> bool:
    mod = _load_presets_module()
    if mod is not None:
        fn = getattr(mod, "is_local_provider", None)
        if callable(fn):
            return bool(fn(provider_id, base_url))
    raw = (base_url or "").strip()
    if not raw:
        return False
    try:
        parsed = urllib.parse.urlsplit(raw)
        host = (parsed.hostname or "").strip().lower()
        return host in _LOCAL_HOSTNAMES
    except ValueError:
        return False


def _validate_provider_base_url(base_url: str, provider_id: str = "") -> str:
    cleaned = (base_url or "").strip().rstrip("/")
    if not cleaned:
        raise UsageError(
            f"base_url is required for provider '{provider_id}' (no preset default found).",
            details={"provider_id": provider_id},
        )
    try:
        parsed = urllib.parse.urlsplit(cleaned)
    except ValueError as exc:
        raise UsageError(
            f"Invalid base_url '{cleaned}' for provider '{provider_id}': {exc}",
            details={"provider_id": provider_id, "base_url": cleaned},
        ) from exc

    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https"):
        raise UsageError(
            f"Unsupported URL scheme '{scheme or '<none>'}' for provider '{provider_id}'. Only 'http' and 'https' are allowed.",
            details={"provider_id": provider_id, "scheme": scheme},
        )

    host = (parsed.hostname or "").strip().lower()
    if not host:
        raise UsageError(
            f"base_url for provider '{provider_id}' must include a valid hostname.",
            details={"provider_id": provider_id, "base_url": cleaned},
        )

    if host in _BLOCKED_METADATA_HOSTS:
        raise UsageError(
            f"Blocked cloud metadata host '{host}' in base_url for provider '{provider_id}'.",
            details={"provider_id": provider_id, "host": host},
        )
    try:
        ip = ipaddress.ip_address(host)
        mapped = getattr(ip, "ipv4_mapped", None)
        if str(ip) in _BLOCKED_METADATA_HOSTS or (
            mapped is not None and str(mapped) in _BLOCKED_METADATA_HOSTS
        ):
            raise UsageError(
                f"Blocked cloud metadata IP '{host}' in base_url for provider '{provider_id}'.",
                details={"provider_id": provider_id, "host": host},
            )
    except ValueError:
        pass

    return cleaned


def _parse_since_iso(since: Optional[str]) -> Optional[str]:
    if not since or not since.strip():
        return None
    s = since.strip()
    m = _RELATIVE_SINCE_RE.match(s)
    if m:
        qty = int(m.group(1))
        unit = m.group(2).lower()
        delta_map = {
            "s": timedelta(seconds=qty),
            "m": timedelta(minutes=qty),
            "h": timedelta(hours=qty),
            "d": timedelta(days=qty),
            "w": timedelta(weeks=qty),
        }
        dt = datetime.now(timezone.utc) - delta_map[unit]
        return dt.isoformat()
    return s


def _local_hash_embed(text: str, dim: int = 256) -> list[float]:
    """Deterministic, dependency-free L2-normalized local fallback embedding via SHA-256 n-grams."""
    eff_dim = max(8, int(dim))
    vec = [0.0] * eff_dim
    cleaned = (text or "").strip().lower()
    tokens = re.findall(r"[a-z0-9_]+", cleaned)
    features: list[str] = list(tokens)
    # Add character trigrams for subword similarity
    compact = re.sub(r"\s+", " ", cleaned)
    if len(compact) >= 3:
        for i in range(len(compact) - 2):
            features.append(f"3g:{compact[i : i + 3]}")
    if not features:
        features = [cleaned or "<empty>"]

    for feat in features:
        digest = hashlib.sha256(feat.encode("utf-8")).digest()
        idx = int.from_bytes(digest[:4], "little") % eff_dim
        sign = 1.0 if (digest[4] & 1) == 0 else -1.0
        vec[idx] += sign

    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0.0:
        vec = [round(v / norm, 8) for v in vec]
    return vec


class ProviderManager:
    """Manages LLM providers, encrypted credentials, model catalog, calls, embeddings, and usage ledger."""

    def __init__(
        self,
        config: AIOSConfig,
        store: SQLiteStore,
        bus: Any = None,
    ) -> None:
        self.config = config
        self.store = store
        self.bus = bus
        self.vault = ProviderSecretVault(config.home_dir)
        self._adapters: dict[str, ProviderAdapter] = {}
        self._adapter_lock = threading.Lock()
        self._embed_cache: dict[str, list[float]] = {}
        self._embed_cache_lock = threading.Lock()
        self._ensure_schema()

    def _ensure_schema(self) -> None:
        """Ensure v4.0 provider/model embedding columns and embedding_cache table exist."""
        try:
            with self.store.transaction(immediate=True) as conn:
                cols = {
                    str(r["name"])
                    for r in conn.execute("PRAGMA table_info(models)").fetchall()
                }
                if "supports_embeddings" not in cols:
                    conn.execute(
                        "ALTER TABLE models ADD COLUMN supports_embeddings INTEGER NOT NULL DEFAULT 0"
                    )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS embedding_cache (
                        cache_key TEXT PRIMARY KEY,
                        provider_id TEXT NOT NULL,
                        model_id TEXT NOT NULL,
                        content_hash TEXT NOT NULL,
                        dim INTEGER NOT NULL,
                        vector_json TEXT NOT NULL,
                        created_at TEXT NOT NULL
                    )
                    """
                )
        except Exception:
            pass

    def _invalidate_adapter(self, provider_id: str) -> None:
        with self._adapter_lock:
            self._adapters.pop(provider_id, None)

    def _emit_event(self, topic: str, agent_id: str, payload: dict[str, Any]) -> None:
        if self.bus is None:
            return
        pub = getattr(self.bus, "publish", None)
        if callable(pub):
            try:
                pub(topic=topic, agent_id=agent_id, payload=payload)
            except Exception:
                pass

    def list_presets(self) -> list[dict[str, Any]]:
        presets = _all_presets()
        result: list[dict[str, Any]] = []
        for pid, cfg in presets.items():
            entry: dict[str, Any] = {
                "provider_id": pid,
                "name": str(cfg.get("name") or pid),
                "kind": cfg.get("kind", "openai_compat"),
                "base_url": cfg.get("base_url", ""),
                "requires_key": bool(cfg.get("requires_key", True)),
                "env_var": cfg.get("env_var", ""),
                "is_local": bool(cfg.get("is_local", cfg.get("local", False))),
                "local": bool(cfg.get("local", cfg.get("is_local", False))),
                "supports_embeddings": bool(cfg.get("supports_embeddings", False)),
                "description": str(cfg.get("description") or ""),
            }
            if cfg.get("alt_base_urls"):
                entry["alt_base_urls"] = dict(cfg["alt_base_urls"])
            result.append(entry)
        return result

    def add_provider(
        self,
        provider_id: str,
        kind: Optional[str] = None,
        base_url: Optional[str] = None,
        api_key: Optional[str] = None,
        name: Optional[str] = None,
        label: str = "default",
        enabled: bool = True,
        meta: Optional[dict[str, Any]] = None,
        requires_key: Optional[bool] = None,
        preset: Optional[str] = None,
    ) -> dict[str, Any]:
        pid = (provider_id or "").strip().lower()
        if not pid:
            raise UsageError("provider_id must be a non-empty string.")

        preset_key = (preset or "").strip().lower() or pid
        preset_cfg = _get_preset(preset_key)
        if preset is not None and preset.strip() and preset_cfg is None:
            raise UsageError(
                f"Unknown provider preset '{preset}'.",
                details={"preset": preset},
            )
        preset_data = preset_cfg or {}

        eff_kind = (kind or preset_data.get("kind") or "openai_compat").strip().lower()
        if eff_kind not in _VALID_KINDS:
            raise UsageError(
                f"Unsupported provider kind '{eff_kind}'. Expected one of: {', '.join(sorted(_VALID_KINDS))}.",
                details={"kind": eff_kind},
            )

        raw_base_url = (base_url or preset_data.get("base_url") or "").strip().rstrip("/")
        eff_base_url = _validate_provider_base_url(raw_base_url, provider_id=pid)

        eff_name = (name or preset_data.get("name") or pid).strip()
        if requires_key is not None:
            eff_requires_key = bool(requires_key)
        elif "requires_key" in preset_data:
            eff_requires_key = bool(preset_data["requires_key"])
        else:
            eff_requires_key = not _is_local_provider(pid, eff_base_url)

        eff_meta = dict(meta or {})
        if preset is not None and preset.strip() and "preset" not in eff_meta:
            eff_meta["preset"] = preset_key
        if "local" not in eff_meta:
            eff_meta["local"] = _is_local_provider(preset_key, eff_base_url)
        if preset_data.get("env_var") and "env_var" not in eff_meta:
            eff_meta["env_var"] = preset_data["env_var"]

        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO providers (
                    provider_id, kind, name, base_url, enabled, requires_key, meta_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(provider_id) DO UPDATE SET
                    kind = excluded.kind,
                    name = excluded.name,
                    base_url = excluded.base_url,
                    enabled = excluded.enabled,
                    requires_key = excluded.requires_key,
                    meta_json = excluded.meta_json,
                    updated_at = excluded.updated_at
                """,
                (
                    pid,
                    eff_kind,
                    eff_name,
                    eff_base_url,
                    1 if enabled else 0,
                    1 if eff_requires_key else 0,
                    json.dumps(eff_meta, separators=(",", ":")),
                    now,
                    now,
                ),
            )

            if api_key is not None and api_key != "":
                self._store_credential_tx(conn, pid, api_key, label=label, now=now)

            # Seed preset default models if none exist yet for this provider
            existing_models = conn.execute(
                "SELECT COUNT(*) AS cnt FROM models WHERE provider_id = ?",
                (pid,),
            ).fetchone()
            if (existing_models is None or int(existing_models["cnt"]) == 0) and preset_data.get("default_models"):
                for m in preset_data["default_models"]:
                    self._upsert_model_tx(conn, pid, m, now=now)

        self._invalidate_adapter(pid)
        return self.get_provider(pid)

    def _store_credential_tx(
        self,
        conn: Any,
        provider_id: str,
        api_key: str,
        *,
        label: str = "default",
        now: Optional[str] = None,
    ) -> dict[str, Any]:
        ts = now or utc_now_iso()
        aad = f"{provider_id}:{label}"
        ciphertext, nonce, hint = self.vault.encrypt(api_key, aad=aad)
        existing = conn.execute(
            """
            SELECT cred_id FROM provider_credentials
            WHERE provider_id = ? AND label = ?
            """,
            (provider_id, label),
        ).fetchone()
        if existing is not None:
            cred_id = str(existing["cred_id"])
            conn.execute(
                """
                UPDATE provider_credentials
                SET ciphertext = ?, nonce = ?, key_hint = ?, updated_at = ?
                WHERE cred_id = ?
                """,
                (ciphertext, nonce, hint, ts, cred_id),
            )
        else:
            cred_id = new_id("cred")
            conn.execute(
                """
                INSERT INTO provider_credentials (
                    cred_id, provider_id, label, ciphertext, nonce, key_hint, created_at, updated_at, last_ok_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL)
                """,
                (cred_id, provider_id, label, ciphertext, nonce, hint, ts, ts),
            )
        return {"cred_id": cred_id, "label": label, "key_hint": hint, "updated_at": ts}

    @staticmethod
    def _upsert_model_tx(
        conn: Any,
        provider_id: str,
        model_dict: dict[str, Any],
        *,
        now: str,
    ) -> None:
        model_id = str(model_dict.get("model_id") or "").strip()
        if not model_id:
            return
        display_name = str(model_dict.get("display_name") or model_id)
        context_window = int(model_dict.get("context_window") or 128000)
        modalities = model_dict.get("modalities")
        if not isinstance(modalities, list):
            modalities = ["text"]
        else:
            modalities = [str(m) for m in modalities]
        price_in = float(model_dict.get("price_in_per_m") or 0.0)
        price_out = float(model_dict.get("price_out_per_m") or 0.0)
        supports_embeddings = 1 if (
            model_dict.get("supports_embeddings", False) or "embeddings" in modalities
        ) else 0
        if supports_embeddings and "embeddings" not in modalities:
            modalities.append("embeddings")
        tools_supported = 1 if model_dict.get("tools_supported", not bool(supports_embeddings)) else 0
        vision_supported = 1 if (model_dict.get("vision_supported", False) or "vision" in modalities) else 0

        conn.execute(
            """
            INSERT INTO models (
                provider_id, model_id, display_name, context_window, modalities_json,
                price_in_per_m, price_out_per_m, tools_supported, vision_supported,
                supports_embeddings, synced_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(provider_id, model_id) DO UPDATE SET
                display_name = excluded.display_name,
                context_window = excluded.context_window,
                modalities_json = excluded.modalities_json,
                price_in_per_m = excluded.price_in_per_m,
                price_out_per_m = excluded.price_out_per_m,
                tools_supported = excluded.tools_supported,
                vision_supported = excluded.vision_supported,
                supports_embeddings = excluded.supports_embeddings,
                synced_at = excluded.synced_at
            """,
            (
                provider_id,
                model_id,
                display_name,
                context_window,
                json.dumps(modalities, separators=(",", ":")),
                price_in,
                price_out,
                tools_supported,
                vision_supported,
                supports_embeddings,
                now,
            ),
        )

    def _row_to_provider_dict(self, row: Any) -> dict[str, Any]:
        pid = str(row["provider_id"])
        cred = self.store.fetchone(
            """
            SELECT cred_id, label, key_hint, last_ok_at, updated_at
            FROM provider_credentials
            WHERE provider_id = ?
            ORDER BY CASE WHEN label = 'default' THEN 0 ELSE 1 END, updated_at DESC
            LIMIT 1
            """,
            (pid,),
        )
        try:
            meta = json.loads(row["meta_json"]) if row["meta_json"] else {}
        except ValueError:
            meta = {}
        local = bool(meta.get("local")) or _is_local_provider(pid, str(row["base_url"]))
        from aios.kernel.dispatcher import _redact_sensitive

        safe_meta = _redact_sensitive(meta) if isinstance(meta, dict) else {}
        return {
            "provider_id": pid,
            "kind": str(row["kind"]),
            "name": str(row["name"]),
            "base_url": str(row["base_url"]),
            "enabled": bool(row["enabled"]),
            "requires_key": bool(row["requires_key"]),
            "local": local,
            "has_key": cred is not None,
            "key_hint": str(cred["key_hint"]) if cred is not None else "",
            "last_ok_at": cred["last_ok_at"] if cred is not None else None,
            "meta": safe_meta,
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def get_provider(self, provider_id: str) -> dict[str, Any]:
        row = self.store.fetchone(
            "SELECT * FROM providers WHERE provider_id = ?",
            (provider_id,),
        )
        if row is None:
            raise NotFoundError(
                f"Provider '{provider_id}' not found.",
                details={"provider_id": provider_id},
            )
        return self._row_to_provider_dict(row)

    def list_providers(self) -> list[dict[str, Any]]:
        rows = self.store.fetchall("SELECT * FROM providers ORDER BY provider_id ASC")
        return [self._row_to_provider_dict(r) for r in rows]

    def remove_provider(self, provider_id: str) -> dict[str, Any]:
        row = self.store.fetchone(
            "SELECT provider_id FROM providers WHERE provider_id = ?",
            (provider_id,),
        )
        if row is None:
            raise NotFoundError(
                f"Provider '{provider_id}' not found.",
                details={"provider_id": provider_id},
            )
        with self.store.transaction(immediate=True) as conn:
            conn.execute("DELETE FROM models WHERE provider_id = ?", (provider_id,))
            conn.execute("DELETE FROM provider_credentials WHERE provider_id = ?", (provider_id,))
            conn.execute("DELETE FROM providers WHERE provider_id = ?", (provider_id,))
        self._invalidate_adapter(provider_id)
        return {"removed": True, "provider_id": provider_id}

    def rotate_key(
        self,
        provider_id: str,
        api_key: str,
        label: str = "default",
    ) -> dict[str, Any]:
        if not api_key:
            raise UsageError("api_key must be a non-empty string.")
        row = self.store.fetchone(
            "SELECT provider_id FROM providers WHERE provider_id = ?",
            (provider_id,),
        )
        if row is None:
            raise NotFoundError(
                f"Provider '{provider_id}' not found.",
                details={"provider_id": provider_id},
            )
        with self.store.transaction(immediate=True) as conn:
            info = self._store_credential_tx(conn, provider_id, api_key, label=label)
        self._invalidate_adapter(provider_id)
        return {
            "provider_id": provider_id,
            "rotated": True,
            **info,
        }

    def _decrypt_api_key(self, provider_id: str, meta: dict[str, Any]) -> Optional[str]:
        cred = self.store.fetchone(
            """
            SELECT label, ciphertext, nonce
            FROM provider_credentials
            WHERE provider_id = ?
            ORDER BY CASE WHEN label = 'default' THEN 0 ELSE 1 END, updated_at DESC
            LIMIT 1
            """,
            (provider_id,),
        )
        if cred is not None:
            aad = f"{provider_id}:{cred['label']}"
            return self.vault.decrypt(str(cred["ciphertext"]), str(cred["nonce"]), aad=aad)

        # Optional env var fallback if defined in preset/meta
        env_var = meta.get("env_var") or (_get_preset(provider_id) or {}).get("env_var")
        if isinstance(env_var, str) and env_var:
            val = os.environ.get(env_var, "").strip()
            if val:
                return val
        return None

    def get_adapter(self, provider_id: str) -> ProviderAdapter:
        with self._adapter_lock:
            cached = self._adapters.get(provider_id)
            if cached is not None:
                return cached

        row = self.store.fetchone(
            "SELECT * FROM providers WHERE provider_id = ?",
            (provider_id,),
        )
        if row is None:
            raise NotFoundError(
                f"Provider '{provider_id}' not found.",
                details={"provider_id": provider_id},
            )
        if not bool(row["enabled"]):
            raise ProviderError(
                f"Provider '{provider_id}' is disabled.",
                retryable=False,
                details={"provider_id": provider_id},
            )

        try:
            meta = json.loads(row["meta_json"]) if row["meta_json"] else {}
        except ValueError:
            meta = {}

        api_key = self._decrypt_api_key(provider_id, meta)
        if bool(row["requires_key"]) and not api_key:
            raise ProviderError(
                f"Provider '{provider_id}' requires an API key, but none is configured.",
                retryable=False,
                details={"provider_id": provider_id},
            )

        kind = str(row["kind"])
        base_url = str(row["base_url"])
        extra_headers = meta.get("headers") if isinstance(meta.get("headers"), dict) else None
        timeout_s = float(meta.get("timeout_s") or 60.0)
        max_retries = int(meta.get("max_retries") if meta.get("max_retries") is not None else 2)

        if kind == "openai_compat":
            adapter: ProviderAdapter = OpenAICompatAdapter(
                provider_id=provider_id,
                base_url=base_url,
                api_key=api_key,
                timeout_s=timeout_s,
                max_retries=max_retries,
                extra_headers=extra_headers,
            )
        elif kind == "anthropic":
            adapter = AnthropicAdapter(
                provider_id=provider_id,
                base_url=base_url,
                api_key=api_key,
                timeout_s=timeout_s,
                max_retries=max_retries,
                extra_headers=extra_headers,
            )
        elif kind == "gemini":
            adapter = GeminiAdapter(
                provider_id=provider_id,
                base_url=base_url,
                api_key=api_key,
                timeout_s=timeout_s,
                max_retries=max_retries,
                extra_headers=extra_headers,
            )
        else:
            raise ProviderError(
                f"Unsupported provider kind '{kind}'.",
                retryable=False,
                details={"provider_id": provider_id, "kind": kind},
            )

        with self._adapter_lock:
            self._adapters[provider_id] = adapter
        return adapter

    def test_provider(self, provider_id: str) -> dict[str, Any]:
        adapter = self.get_adapter(provider_id)
        result = adapter.health()
        if result.get("ok"):
            now = utc_now_iso()
            with self.store.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE provider_credentials SET last_ok_at = ? WHERE provider_id = ?",
                    (now, provider_id),
                )
            result["last_ok_at"] = now
        return result

    def sync_models(self, provider_id: Optional[str] = None) -> dict[str, Any]:
        if provider_id is not None:
            rows = self.store.fetchall(
                "SELECT * FROM providers WHERE provider_id = ?",
                (provider_id,),
            )
            if not rows:
                raise NotFoundError(
                    f"Provider '{provider_id}' not found.",
                    details={"provider_id": provider_id},
                )
        else:
            rows = self.store.fetchall(
                "SELECT * FROM providers WHERE enabled = 1 ORDER BY provider_id ASC"
            )

        synced_summary: dict[str, Any] = {}
        total_models = 0
        now = utc_now_iso()

        for row in rows:
            pid = str(row["provider_id"])
            preset = _get_preset(pid) or {}
            preset_models_by_id: dict[str, dict[str, Any]] = {
                str(m["model_id"]): dict(m)
                for m in (preset.get("default_models") or [])
                if isinstance(m, dict) and m.get("model_id")
            }

            live_models: list[dict[str, Any]] = []
            live_error: Optional[str] = None
            try:
                adapter = self.get_adapter(pid)
                live_models = adapter.list_models()
            except Exception as exc:
                live_error = str(exc)

            merged: dict[str, dict[str, Any]] = {}
            for mid, pm in preset_models_by_id.items():
                merged[mid] = dict(pm)

            for lm in live_models:
                mid = str(lm.get("model_id") or "").strip()
                if not mid:
                    continue
                if mid in merged:
                    # Preserve preset pricing/context/capabilities when live API doesn't provide them
                    base = dict(merged[mid])
                    if lm.get("display_name") and not base.get("display_name"):
                        base["display_name"] = lm["display_name"]
                    if lm.get("context_window") and not base.get("context_window"):
                        base["context_window"] = lm["context_window"]
                    merged[mid] = base
                else:
                    merged[mid] = dict(lm)

            with self.store.transaction(immediate=True) as conn:
                for model_entry in merged.values():
                    self._upsert_model_tx(conn, pid, model_entry, now=now)

            total_models += len(merged)
            synced_summary[pid] = {
                "models_synced": len(merged),
                "live_fetched": len(live_models),
                "live_error": live_error,
            }

        return {
            "total_models": total_models,
            "providers": synced_summary,
            "synced_at": now,
        }

    def _row_to_model_dict(self, row: Any, local: bool = False) -> dict[str, Any]:
        try:
            modalities = json.loads(row["modalities_json"]) if row["modalities_json"] else ["text"]
        except ValueError:
            modalities = ["text"]
        pid = str(row["provider_id"])
        mid = str(row["model_id"])
        try:
            supports_embeddings = bool(row["supports_embeddings"])
        except (KeyError, IndexError):
            supports_embeddings = "embeddings" in modalities
        return {
            "spec": f"{pid}:{mid}",
            "provider_id": pid,
            "model_id": mid,
            "display_name": str(row["display_name"] or mid),
            "context_window": int(row["context_window"]),
            "modalities": modalities,
            "price_in_per_m": float(row["price_in_per_m"]),
            "price_out_per_m": float(row["price_out_per_m"]),
            "tools_supported": bool(row["tools_supported"]),
            "vision_supported": bool(row["vision_supported"]),
            "supports_embeddings": supports_embeddings,
            "local": local,
            "synced_at": str(row["synced_at"]),
        }

    def list_models(
        self,
        provider_id: Optional[str] = None,
        tools_only: bool = False,
        vision_only: bool = False,
        local_only: bool = False,
        embeddings_only: bool = False,
    ) -> list[dict[str, Any]]:
        clauses: list[str] = []
        params: list[Any] = []
        if provider_id:
            clauses.append("m.provider_id = ?")
            params.append(provider_id)
        if tools_only:
            clauses.append("m.tools_supported = 1")
        if vision_only:
            clauses.append("m.vision_supported = 1")
        if embeddings_only:
            clauses.append("m.supports_embeddings = 1")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.store.fetchall(
            f"""
            SELECT m.*, p.base_url AS provider_base_url, p.meta_json AS provider_meta_json
            FROM models m
            LEFT JOIN providers p ON p.provider_id = m.provider_id
            {where_sql}
            ORDER BY m.provider_id ASC, m.model_id ASC
            """,
            tuple(params),
        )
        result: list[dict[str, Any]] = []
        for row in rows:
            pid = str(row["provider_id"])
            base_url = str(row["provider_base_url"] or "")
            try:
                meta = json.loads(row["provider_meta_json"]) if row["provider_meta_json"] else {}
            except ValueError:
                meta = {}
            is_local = bool(meta.get("local")) or _is_local_provider(pid, base_url)
            if local_only and not is_local:
                continue
            result.append(self._row_to_model_dict(row, local=is_local))
        return result

    def get_model_info(self, model_spec: str) -> dict[str, Any]:
        spec = (model_spec or "").strip()
        if not spec:
            raise UsageError("model_spec must be non-empty.")

        if ":" in spec:
            pid, mid = spec.split(":", 1)
            row = self.store.fetchone(
                """
                SELECT m.*, p.base_url AS provider_base_url, p.meta_json AS provider_meta_json
                FROM models m
                LEFT JOIN providers p ON p.provider_id = m.provider_id
                WHERE m.provider_id = ? AND m.model_id = ?
                """,
                (pid, mid),
            )
        else:
            row = self.store.fetchone(
                """
                SELECT m.*, p.base_url AS provider_base_url, p.meta_json AS provider_meta_json
                FROM models m
                LEFT JOIN providers p ON p.provider_id = m.provider_id
                WHERE m.model_id = ?
                ORDER BY m.provider_id ASC
                LIMIT 1
                """,
                (spec,),
            )

        if row is None:
            raise NotFoundError(
                f"Model '{model_spec}' not found in catalog.",
                details={"model_spec": model_spec},
            )
        pid = str(row["provider_id"])
        base_url = str(row["provider_base_url"] or "")
        try:
            meta = json.loads(row["provider_meta_json"]) if row["provider_meta_json"] else {}
        except ValueError:
            meta = {}
        is_local = bool(meta.get("local")) or _is_local_provider(pid, base_url)
        return self._row_to_model_dict(row, local=is_local)

    def _compute_cost_usd(
        self,
        provider_id: str,
        model_id: str,
        tokens_in: int,
        tokens_out: int,
    ) -> float:
        row = self.store.fetchone(
            """
            SELECT price_in_per_m, price_out_per_m
            FROM models
            WHERE provider_id = ? AND model_id = ?
            """,
            (provider_id, model_id),
        )
        price_in = float(row["price_in_per_m"] or 0.0) if row is not None else 0.0
        price_out = float(row["price_out_per_m"] or 0.0) if row is not None else 0.0
        if price_in == 0.0 and price_out == 0.0:
            mod = _load_presets_module()
            est_fn = getattr(mod, "estimate_model_pricing", None) if mod is not None else None
            if callable(est_fn):
                price_in, price_out = est_fn(model_id, provider_id)
        return (tokens_in / 1_000_000.0) * price_in + (tokens_out / 1_000_000.0) * price_out

    def _record_usage(
        self,
        *,
        agent_id: str,
        provider_id: str,
        model_id: str,
        tokens_in: int,
        tokens_out: int,
        cost_usd: float,
        latency_ms: float,
        status: str = "ok",
        error_code: Optional[str] = None,
        run_id: Optional[str] = None,
        task_id: Optional[str] = None,
    ) -> None:
        ts = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO llm_usage (
                    ts, agent_id, run_id, task_id, provider_id, model_id,
                    tokens_in, tokens_out, cost_usd, latency_ms, status, error_code
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ts,
                    agent_id,
                    run_id,
                    task_id,
                    provider_id,
                    model_id,
                    int(tokens_in),
                    int(tokens_out),
                    float(cost_usd),
                    float(latency_ms),
                    status,
                    error_code,
                ),
            )
        self._emit_event(
            "llm.usage",
            agent_id,
            {
                "provider_id": provider_id,
                "model_id": model_id,
                "tokens_in": int(tokens_in),
                "tokens_out": int(tokens_out),
                "cost_usd": round(float(cost_usd), 8),
                "latency_ms": round(float(latency_ms), 2),
                "status": status,
                "run_id": run_id,
                "task_id": task_id,
            },
        )

    def chat_stream(
        self,
        provider_id: str,
        model_id: str,
        messages: Sequence[ChatMessage | dict[str, Any]],
        tools: Optional[list[dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        agent_id: str = "root",
        run_id: Optional[str] = None,
        task_id: Optional[str] = None,
    ) -> Iterator[StreamChunk]:
        adapter = self.get_adapter(provider_id)
        t0 = time.perf_counter()
        last_usage: Optional[UsageStats] = None
        status = "ok"
        error_code: Optional[str] = None
        try:
            for chunk in adapter.chat_stream(
                model_id=model_id,
                messages=messages,
                tools=tools,
                tool_choice=tool_choice,
                temperature=temperature,
                max_tokens=max_tokens,
            ):
                if chunk.usage is not None:
                    last_usage = chunk.usage
                yield chunk
        except Exception as exc:
            status = "error"
            error_code = exc.code if isinstance(exc, AIOSError) else "ERR_PROVIDER"
            raise
        finally:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            t_in = last_usage.tokens_in if last_usage else 0
            t_out = last_usage.tokens_out if last_usage else 0
            cost = self._compute_cost_usd(provider_id, model_id, t_in, t_out)
            self._record_usage(
                agent_id=agent_id,
                provider_id=provider_id,
                model_id=model_id,
                tokens_in=t_in,
                tokens_out=t_out,
                cost_usd=cost,
                latency_ms=latency_ms,
                status=status,
                error_code=error_code,
                run_id=run_id,
                task_id=task_id,
            )

    def chat(
        self,
        provider_id: str,
        model_id: str,
        messages: Sequence[ChatMessage | dict[str, Any]],
        tools: Optional[list[dict[str, Any]]] = None,
        tool_choice: Optional[Any] = None,
        temperature: Optional[float] = None,
        max_tokens: Optional[int] = None,
        stream: bool = False,
        agent_id: str = "root",
        run_id: Optional[str] = None,
        task_id: Optional[str] = None,
    ) -> ChatResponse | Iterator[StreamChunk]:
        if stream:
            return self.chat_stream(
                provider_id=provider_id,
                model_id=model_id,
                messages=messages,
                tools=tools,
                tool_choice=tool_choice,
                temperature=temperature,
                max_tokens=max_tokens,
                agent_id=agent_id,
                run_id=run_id,
                task_id=task_id,
            )

        adapter = self.get_adapter(provider_id)
        t0 = time.perf_counter()
        try:
            resp = adapter.chat(
                model_id=model_id,
                messages=messages,
                tools=tools,
                tool_choice=tool_choice,
                temperature=temperature,
                max_tokens=max_tokens,
            )
        except Exception as exc:
            latency_ms = (time.perf_counter() - t0) * 1000.0
            err_code = exc.code if isinstance(exc, AIOSError) else "ERR_PROVIDER"
            self._record_usage(
                agent_id=agent_id,
                provider_id=provider_id,
                model_id=model_id,
                tokens_in=0,
                tokens_out=0,
                cost_usd=0.0,
                latency_ms=latency_ms,
                status="error",
                error_code=err_code,
                run_id=run_id,
                task_id=task_id,
            )
            raise

        cost_usd = self._compute_cost_usd(
            provider_id,
            model_id,
            resp.usage.tokens_in,
            resp.usage.tokens_out,
        )
        resp.usage.cost_usd = cost_usd
        self._record_usage(
            agent_id=agent_id,
            provider_id=provider_id,
            model_id=model_id,
            tokens_in=resp.usage.tokens_in,
            tokens_out=resp.usage.tokens_out,
            cost_usd=cost_usd,
            latency_ms=resp.latency_ms,
            status="ok",
            error_code=None,
            run_id=run_id,
            task_id=task_id,
        )
        return resp

    def _resolve_embedding_target(
        self,
        provider_id: Optional[str],
        model_id: Optional[str],
        model_spec: Optional[str],
    ) -> tuple[Optional[str], Optional[str]]:
        eff_pid = (provider_id or "").strip().lower() or None
        eff_mid = (model_id or "").strip() or None
        if model_spec and model_spec.strip():
            spec = model_spec.strip()
            if ":" in spec:
                sp_pid, sp_mid = spec.split(":", 1)
                eff_pid = eff_pid or sp_pid.strip().lower()
                eff_mid = eff_mid or sp_mid.strip()
            else:
                eff_mid = eff_mid or spec

        if eff_pid and eff_mid:
            return eff_pid, eff_mid

        # Search catalog for embedding-capable models on enabled providers
        enabled_providers = {
            p["provider_id"]: p
            for p in self.list_providers()
            if p.get("enabled")
        }
        if not enabled_providers:
            return None, None

        embed_models = self.list_models(provider_id=eff_pid, embeddings_only=True)
        for m in embed_models:
            pid = str(m["provider_id"])
            mid = str(m["model_id"])
            if pid not in enabled_providers:
                continue
            if eff_mid and mid != eff_mid:
                continue
            return pid, mid

        if eff_pid and eff_pid in enabled_providers and eff_mid:
            return eff_pid, eff_mid

        if eff_mid and not eff_pid:
            for pid, prov in enabled_providers.items():
                if prov.get("kind") in ("openai_compat", "gemini"):
                    return pid, eff_mid

        return None, None

    def _embed_cache_get(self, cache_key: str) -> Optional[list[float]]:
        with self._embed_cache_lock:
            cached = self._embed_cache.get(cache_key)
            if cached is not None:
                return list(cached)
        try:
            row = self.store.fetchone(
                "SELECT vector_json FROM embedding_cache WHERE cache_key = ?",
                (cache_key,),
            )
            if row is not None:
                vec = [float(v) for v in json.loads(str(row["vector_json"]))]
                with self._embed_cache_lock:
                    self._embed_cache[cache_key] = vec
                return list(vec)
        except Exception:
            pass
        return None

    def _embed_cache_put(
        self,
        cache_key: str,
        provider_id: str,
        model_id: str,
        content_hash: str,
        vector: list[float],
    ) -> None:
        with self._embed_cache_lock:
            self._embed_cache[cache_key] = list(vector)
        try:
            now = utc_now_iso()
            with self.store.transaction(immediate=True) as conn:
                conn.execute(
                    """
                    INSERT INTO embedding_cache (
                        cache_key, provider_id, model_id, content_hash, dim, vector_json, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(cache_key) DO UPDATE SET
                        dim = excluded.dim,
                        vector_json = excluded.vector_json,
                        created_at = excluded.created_at
                    """,
                    (
                        cache_key,
                        provider_id,
                        model_id,
                        content_hash,
                        len(vector),
                        json.dumps(vector, separators=(",", ":")),
                        now,
                    ),
                )
        except Exception:
            pass

    def embed_local_fallback(
        self,
        texts: Sequence[str],
        *,
        use_cache: bool = True,
        local_dim: int = 256,
        agent_id: str = "root",
        run_id: Optional[str] = None,
        task_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Compute offline SHA-256 hash embeddings without resolving any provider or making network calls."""
        return self.embed(
            texts=texts,
            provider_id=None,
            model_id=None,
            model_spec=None,
            use_cache=use_cache,
            fallback_local=True,
            force_local_fallback=True,
            local_dim=local_dim,
            agent_id=agent_id,
            run_id=run_id,
            task_id=task_id,
        )

    def embed(
        self,
        texts: Sequence[str],
        provider_id: Optional[str] = None,
        model_id: Optional[str] = None,
        *,
        model_spec: Optional[str] = None,
        use_cache: bool = True,
        fallback_local: bool = True,
        force_local_fallback: bool = False,
        local_dim: int = 256,
        agent_id: str = "root",
        run_id: Optional[str] = None,
        task_id: Optional[str] = None,
    ) -> dict[str, Any]:
        """Generate vector embeddings with SHA-256 content-hash caching and optional local fallback."""
        input_list = [str(t) for t in texts]
        eff_dim = max(8, int(local_dim))

        if force_local_fallback:
            eff_pid: Optional[str] = "local_fallback"
            eff_mid: Optional[str] = f"hash-sha256-{eff_dim}"
            use_fallback = True
        else:
            eff_pid, eff_mid = self._resolve_embedding_target(provider_id, model_id, model_spec)
            use_fallback = False

        if not input_list:
            return {
                "provider_id": eff_pid or "local_fallback",
                "model_id": eff_mid or f"hash-sha256-{eff_dim}",
                "vectors": [],
                "dimensions": 0,
                "count": 0,
                "cached": 0,
                "computed": 0,
                "fallback": use_fallback or (eff_pid is None),
            }

        if not use_fallback and (not eff_pid or not eff_mid):
            if not fallback_local:
                raise ProviderError(
                    "No embedding-capable provider/model is configured.",
                    retryable=False,
                    details={"provider_id": provider_id, "model_id": model_id, "model_spec": model_spec},
                )
            use_fallback = True
            eff_pid = "local_fallback"
            eff_mid = f"hash-sha256-{eff_dim}"

        hashes = [hashlib.sha256(t.encode("utf-8")).hexdigest() for t in input_list]
        results: list[Optional[list[float]]] = [None] * len(input_list)
        cached_count = 0
        # Deduplicate missed texts by content hash so repeated texts in a batch are embedded once
        missed_by_hash: dict[str, str] = {}
        missed_indices_by_hash: dict[str, list[int]] = {}

        for idx, (text, h) in enumerate(zip(input_list, hashes)):
            cache_key = f"{eff_pid}:{eff_mid}:{h}"
            if use_cache:
                hit = self._embed_cache_get(cache_key)
                if hit is not None:
                    results[idx] = hit
                    cached_count += 1
                    continue
            if h not in missed_by_hash:
                missed_by_hash[h] = text
                missed_indices_by_hash[h] = []
            missed_indices_by_hash[h].append(idx)

        computed_count = 0
        if missed_by_hash:
            unique_hashes = list(missed_by_hash.keys())
            unique_texts = [missed_by_hash[h] for h in unique_hashes]

            if not use_fallback:
                t0 = time.perf_counter()
                try:
                    adapter = self.get_adapter(eff_pid)
                    embed_fn = getattr(adapter, "embed", None)
                    if not callable(embed_fn):
                        raise ProviderError(
                            f"Provider '{eff_pid}' adapter does not support embeddings.",
                            retryable=False,
                            details={"provider_id": eff_pid, "model_id": eff_mid},
                        )
                    fresh_vectors = embed_fn(unique_texts, eff_mid)
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    approx_tokens = sum(max(1, len(t) // 4) for t in unique_texts)
                    cost_usd = self._compute_cost_usd(eff_pid, eff_mid, approx_tokens, 0)
                    self._record_usage(
                        agent_id=agent_id,
                        provider_id=eff_pid,
                        model_id=eff_mid,
                        tokens_in=approx_tokens,
                        tokens_out=0,
                        cost_usd=cost_usd,
                        latency_ms=latency_ms,
                        status="ok",
                        error_code=None,
                        run_id=run_id,
                        task_id=task_id,
                    )
                except Exception as exc:
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    err_code = exc.code if isinstance(exc, AIOSError) else "ERR_PROVIDER"
                    self._record_usage(
                        agent_id=agent_id,
                        provider_id=eff_pid,
                        model_id=eff_mid,
                        tokens_in=0,
                        tokens_out=0,
                        cost_usd=0.0,
                        latency_ms=latency_ms,
                        status="error",
                        error_code=err_code,
                        run_id=run_id,
                        task_id=task_id,
                    )
                    if not fallback_local:
                        raise
                    use_fallback = True
                    eff_pid = "local_fallback"
                    eff_mid = f"hash-sha256-{max(8, int(local_dim))}"
                    fresh_vectors = [_local_hash_embed(t, dim=local_dim) for t in unique_texts]
            else:
                fresh_vectors = [_local_hash_embed(t, dim=local_dim) for t in unique_texts]

            computed_count = len(unique_texts)
            for h, vec in zip(unique_hashes, fresh_vectors):
                cache_key = f"{eff_pid}:{eff_mid}:{h}"
                if use_cache:
                    self._embed_cache_put(cache_key, eff_pid, eff_mid, h, vec)
                for idx in missed_indices_by_hash[h]:
                    results[idx] = list(vec)

        final_vectors = [v if v is not None else [] for v in results]
        return {
            "provider_id": eff_pid,
            "model_id": eff_mid,
            "vectors": final_vectors,
            "dimensions": len(final_vectors[0]) if final_vectors else 0,
            "count": len(final_vectors),
            "cached": cached_count,
            "computed": computed_count,
            "fallback": use_fallback,
        }

    def usage_summary(
        self,
        by: str = "model",
        agent_id: Optional[str] = None,
        since: Optional[str] = None,
    ) -> dict[str, Any]:
        group_key = (by or "model").strip().lower()
        group_expr_map = {
            "model": "provider_id || ':' || model_id",
            "provider": "provider_id",
            "agent": "agent_id",
            "day": "substr(ts, 1, 10)",
        }
        if group_key not in group_expr_map:
            raise UsageError(
                f"Unsupported usage_summary grouping '{by}'. Expected one of: model, provider, agent, day.",
                details={"by": by},
            )

        clauses: list[str] = []
        params: list[Any] = []
        if agent_id:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        since_iso = _parse_since_iso(since)
        if since_iso:
            clauses.append("ts >= ?")
            params.append(since_iso)

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        group_expr = group_expr_map[group_key]

        rows = self.store.fetchall(
            f"""
            SELECT
                {group_expr} AS group_key,
                COUNT(*) AS calls,
                SUM(CASE WHEN status = 'ok' THEN 1 ELSE 0 END) AS ok_calls,
                SUM(CASE WHEN status != 'ok' THEN 1 ELSE 0 END) AS error_calls,
                COALESCE(SUM(tokens_in), 0) AS tokens_in,
                COALESCE(SUM(tokens_out), 0) AS tokens_out,
                COALESCE(SUM(cost_usd), 0.0) AS cost_usd,
                COALESCE(AVG(latency_ms), 0.0) AS avg_latency_ms
            FROM llm_usage
            {where_sql}
            GROUP BY {group_expr}
            ORDER BY cost_usd DESC, calls DESC
            """,
            tuple(params),
        )

        items: list[dict[str, Any]] = []
        total_calls = 0
        total_in = 0
        total_out = 0
        total_cost = 0.0
        for row in rows:
            calls = int(row["calls"] or 0)
            t_in = int(row["tokens_in"] or 0)
            t_out = int(row["tokens_out"] or 0)
            cost = float(row["cost_usd"] or 0.0)
            total_calls += calls
            total_in += t_in
            total_out += t_out
            total_cost += cost
            items.append(
                {
                    "key": str(row["group_key"]),
                    "calls": calls,
                    "ok_calls": int(row["ok_calls"] or 0),
                    "error_calls": int(row["error_calls"] or 0),
                    "tokens_in": t_in,
                    "tokens_out": t_out,
                    "total_tokens": t_in + t_out,
                    "cost_usd": round(cost, 8),
                    "avg_latency_ms": round(float(row["avg_latency_ms"] or 0.0), 2),
                }
            )

        return {
            "by": group_key,
            "agent_id": agent_id,
            "since": since_iso,
            "totals": {
                "calls": total_calls,
                "tokens_in": total_in,
                "tokens_out": total_out,
                "total_tokens": total_in + total_out,
                "cost_usd": round(total_cost, 8),
            },
            "groups": items,
        }


# ---------------------------------------------------------------------------
# Kernel command specs & handlers
# ---------------------------------------------------------------------------


class _EmptyArgs(BaseModel):
    pass


class ProviderAddArgs(BaseModel):
    provider_id: str
    kind: Optional[str] = None
    base_url: Optional[str] = None
    api_key: Optional[str] = None
    name: Optional[str] = None
    label: str = "default"
    enabled: bool = True
    meta: dict[str, Any] = Field(default_factory=dict)
    preset: Optional[str] = None


class ProviderIdArgs(BaseModel):
    provider_id: str


class ProviderRotateArgs(BaseModel):
    provider_id: str
    api_key: str
    label: str = "default"


class ModelSyncArgs(BaseModel):
    provider_id: Optional[str] = None


class ModelListArgs(BaseModel):
    provider_id: Optional[str] = None
    tools_only: bool = False
    vision_only: bool = False
    local_only: bool = False
    embeddings_only: bool = False


class ModelInfoArgs(BaseModel):
    model_spec: str


class ProviderEmbedArgs(BaseModel):
    texts: Optional[list[str]] = None
    text: Optional[str] = None
    provider_id: Optional[str] = None
    model_id: Optional[str] = None
    model_spec: Optional[str] = None
    use_cache: bool = True
    fallback_local: bool = True
    local_dim: int = 256


class UsageSummaryArgs(BaseModel):
    by: str = "model"
    agent_id: Optional[str] = None
    since: Optional[str] = None


def _resolve_provider_manager(ctx: Any) -> ProviderManager:
    mgr = getattr(ctx, "providers", None)
    if mgr is not None:
        return mgr
    mgr = ProviderManager(ctx.config, ctx.store, bus=getattr(ctx, "bus", None))
    try:
        ctx.providers = mgr
    except Exception:
        pass
    return mgr


def _handle_provider_presets(ctx: Any, args: _EmptyArgs) -> dict[str, Any]:
    return {"presets": _resolve_provider_manager(ctx).list_presets()}


def _handle_provider_add(ctx: Any, args: ProviderAddArgs) -> dict[str, Any]:
    return _resolve_provider_manager(ctx).add_provider(
        provider_id=args.provider_id,
        kind=args.kind,
        base_url=args.base_url,
        api_key=args.api_key,
        name=args.name,
        label=args.label,
        enabled=args.enabled,
        meta=args.meta,
        preset=args.preset,
    )


def _handle_provider_list(ctx: Any, args: _EmptyArgs) -> dict[str, Any]:
    return {"providers": _resolve_provider_manager(ctx).list_providers()}


def _handle_provider_test(ctx: Any, args: ProviderIdArgs) -> dict[str, Any]:
    return _resolve_provider_manager(ctx).test_provider(args.provider_id)


def _handle_provider_rotate(ctx: Any, args: ProviderRotateArgs) -> dict[str, Any]:
    return _resolve_provider_manager(ctx).rotate_key(
        provider_id=args.provider_id,
        api_key=args.api_key,
        label=args.label,
    )


def _handle_provider_rm(ctx: Any, args: ProviderIdArgs) -> dict[str, Any]:
    return _resolve_provider_manager(ctx).remove_provider(args.provider_id)


def _handle_model_sync(ctx: Any, args: ModelSyncArgs) -> dict[str, Any]:
    return _resolve_provider_manager(ctx).sync_models(provider_id=args.provider_id)


def _handle_model_list(ctx: Any, args: ModelListArgs) -> dict[str, Any]:
    models = _resolve_provider_manager(ctx).list_models(
        provider_id=args.provider_id,
        tools_only=args.tools_only,
        vision_only=args.vision_only,
        local_only=args.local_only,
        embeddings_only=args.embeddings_only,
    )
    return {"models": models}


def _handle_model_info(ctx: Any, args: ModelInfoArgs) -> dict[str, Any]:
    return _resolve_provider_manager(ctx).get_model_info(args.model_spec)


def _handle_provider_embed(ctx: Any, args: ProviderEmbedArgs) -> dict[str, Any]:
    if args.texts is not None:
        texts = list(args.texts)
    elif args.text is not None:
        texts = [args.text]
    else:
        raise UsageError("Either 'texts' (list of strings) or 'text' (string) is required.")

    agent_id = getattr(ctx, "agent_id", None) or "root"
    router = getattr(ctx, "router", None)
    if router is not None:
        embed_via_router = getattr(router, "embed", None)
        if callable(embed_via_router):
            eff_model_spec: Optional[str] = None
            if args.model_spec and args.model_spec.strip():
                raw_spec = args.model_spec.strip()
                if args.provider_id and ":" not in raw_spec:
                    eff_model_spec = f"{args.provider_id.strip().lower()}:{raw_spec}"
                else:
                    eff_model_spec = raw_spec
            elif args.provider_id and args.model_id:
                eff_model_spec = f"{args.provider_id.strip().lower()}:{args.model_id.strip()}"
            elif args.model_id:
                eff_model_spec = args.model_id.strip()

            router_kwargs: dict[str, Any] = {
                "agent_id": agent_id,
                "texts": texts,
                "model_spec": eff_model_spec,
                "use_cache": args.use_cache,
                "fallback_local": args.fallback_local,
                "local_dim": args.local_dim,
            }
            if args.provider_id and not eff_model_spec:
                router_kwargs["provider_id"] = args.provider_id.strip().lower()
            return embed_via_router(**router_kwargs)

    return _resolve_provider_manager(ctx).embed(
        texts=texts,
        provider_id=args.provider_id,
        model_id=args.model_id,
        model_spec=args.model_spec,
        use_cache=args.use_cache,
        fallback_local=args.fallback_local,
        local_dim=args.local_dim,
        agent_id=agent_id,
    )


def _handle_usage_summary(ctx: Any, args: UsageSummaryArgs) -> dict[str, Any]:
    return _resolve_provider_manager(ctx).usage_summary(
        by=args.by,
        agent_id=args.agent_id,
        since=args.since,
    )


def register_provider_commands(registry: CommandRegistry) -> None:
    specs = [
        CommandSpec(
            name="provider.presets",
            description="List built-in LLM provider presets.",
            args_model=_EmptyArgs,
            required_capability="provider.read",
            read_only=True,
            handler=_handle_provider_presets,
        ),
        CommandSpec(
            name="provider.add",
            description="Register or update an LLM provider and optionally store its encrypted API key.",
            args_model=ProviderAddArgs,
            required_capability="provider.write",
            redact_fields={"api_key", "credential"},
            handler=_handle_provider_add,
        ),
        CommandSpec(
            name="provider.list",
            description="List configured LLM providers (never exposes raw API keys).",
            args_model=_EmptyArgs,
            required_capability="provider.read",
            read_only=True,
            handler=_handle_provider_list,
        ),
        CommandSpec(
            name="provider.test",
            description="Test connectivity and credentials for a configured LLM provider.",
            args_model=ProviderIdArgs,
            required_capability="provider.read",
            read_only=True,
            handler=_handle_provider_test,
        ),
        CommandSpec(
            name="provider.rotate",
            description="Rotate the encrypted API key for a configured LLM provider.",
            args_model=ProviderRotateArgs,
            required_capability="provider.write",
            redact_fields={"api_key", "credential"},
            handler=_handle_provider_rotate,
        ),
        CommandSpec(
            name="provider.rm",
            description="Remove a configured LLM provider, its credentials, and cached models.",
            args_model=ProviderIdArgs,
            required_capability="provider.write",
            handler=_handle_provider_rm,
        ),
        CommandSpec(
            name="model.sync",
            description="Sync available models from one or all enabled LLM providers.",
            args_model=ModelSyncArgs,
            required_capability="provider.write",
            handler=_handle_model_sync,
        ),
        CommandSpec(
            name="model.list",
            description="List models in the local catalog with optional filters.",
            args_model=ModelListArgs,
            required_capability="provider.read",
            read_only=True,
            handler=_handle_model_list,
        ),
        CommandSpec(
            name="model.info",
            description="Get detailed metadata and pricing for a model (provider:model or model).",
            args_model=ModelInfoArgs,
            required_capability="provider.read",
            read_only=True,
            handler=_handle_model_info,
        ),
        CommandSpec(
            name="provider.embed",
            description="Generate vector embeddings for one or more texts using the embed tier or specified provider/model.",
            args_model=ProviderEmbedArgs,
            required_capability="provider.read",
            read_only=True,
            handler=_handle_provider_embed,
        ),
        CommandSpec(
            name="usage.summary",
            description="Summarize LLM token and USD cost usage by model, provider, agent, or day.",
            args_model=UsageSummaryArgs,
            required_capability="provider.read",
            read_only=True,
            handler=_handle_usage_summary,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
