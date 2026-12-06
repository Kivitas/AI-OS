from __future__ import annotations

import hashlib
import json
import re
import threading
import time
from collections import OrderedDict
from typing import Any, Optional

from pydantic import BaseModel, Field

from aios.channels.adapters import (
    SUPPORTED_CHANNEL_KINDS,
    ChannelAdapter,
    _get_header_ci,
    build_adapter,
)
from aios.core.config import AIOSConfig
from aios.core.errors import ConflictError, NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import new_id, utc_now_iso
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.providers.vault import ProviderSecretVault
from aios.store.sqlite_store import SQLiteStore

_SECRET_CONFIG_KEYS: frozenset[str] = frozenset(
    {
        "bot_token",
        "webhook_secret",
        "webhook_url",
        "signing_secret",
        "secret_token",
        "smtp_password",
        "api_key",
        "access_token",
        "password",
    }
)

_SECRET_HEADER_KEYS: frozenset[str] = frozenset(
    {
        "authorization",
        "x-api-key",
        "cookie",
        "proxy-authorization",
        "x-auth-token",
        "x-access-token",
        "api-key",
    }
)

_APPROVAL_CMD_RE = re.compile(r"^/(approve|reject)\s+(\S+)(?:\s+(.*))?$", re.IGNORECASE | re.DOTALL)


class ChannelManager:
    """Manages encrypted messaging channels, outbound approval cards, and allowlisted inbound routing."""

    def __init__(
        self,
        ctx: Any,
        config: AIOSConfig,
        store: SQLiteStore,
        bus: Any = None,
    ) -> None:
        self.ctx = ctx
        self.config = config
        self.store = store
        self.bus = bus if bus is not None else getattr(ctx, "bus", None)
        self._vault = ProviderSecretVault(config.home_dir)
        self._replay_lock = threading.Lock()
        self._replay_cache: OrderedDict[tuple[str, str, str], float] = OrderedDict()
        self._replay_ttl_s: float = 600.0
        self._replay_cache_max: int = 4096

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
    def _aad(channel_id: str) -> str:
        return f"channel:{channel_id}"

    def _encrypt_secrets(
        self,
        channel_id: str,
        secrets_dict: dict[str, str],
    ) -> tuple[Optional[str], Optional[str], list[str]]:
        clean: dict[str, str] = {}
        for k, v in (secrets_dict or {}).items():
            key = str(k).strip()
            if not key or v is None:
                continue
            val = str(v)
            if not val:
                continue
            clean[key] = val
        if not clean:
            return None, None, []
        plaintext = json.dumps(clean, sort_keys=True, separators=(",", ":"))
        ciphertext, nonce, _ = self._vault.encrypt(plaintext, aad=self._aad(channel_id))
        return ciphertext, nonce, sorted(clean.keys())

    def _decrypt_secrets(self, row: Any) -> dict[str, str]:
        ciphertext = row["secrets_ciphertext"]
        nonce = row["secrets_nonce"]
        if not ciphertext or not nonce:
            return {}
        plaintext = self._vault.decrypt(
            str(ciphertext),
            str(nonce),
            aad=self._aad(str(row["channel_id"])),
        )
        parsed = json.loads(plaintext)
        if not isinstance(parsed, dict):
            return {}
        return {str(k): str(v) for k, v in parsed.items() if v is not None}

    def _fetch_row(self, channel_id: str) -> Any:
        row = self.store.fetchone(
            "SELECT * FROM channels WHERE channel_id = ?",
            (channel_id,),
        )
        if row is None:
            raise NotFoundError(
                f"Channel '{channel_id}' not found.",
                details={"channel_id": channel_id},
            )
        return row

    @staticmethod
    def _assert_access(row: Any, caller_agent: str) -> None:
        if caller_agent == "root":
            return
        if str(row["agent_id"]) != caller_agent and str(row["created_by"]) != caller_agent:
            raise PolicyDeniedError(
                f"Agent '{caller_agent}' is not authorized to access channel '{row['channel_id']}'.",
                details={"caller_agent": caller_agent, "channel_id": str(row["channel_id"])},
            )

    @staticmethod
    def _row_to_dict(row: Any) -> dict[str, Any]:
        """Return a sanitized channel view — NEVER includes ciphertext, nonce, or raw secrets."""
        cfg = json.loads(row["config_json"]) if row["config_json"] else {}
        if isinstance(cfg, dict):
            for k in list(cfg.keys()):
                if str(k).strip().lower() in _SECRET_CONFIG_KEYS:
                    cfg.pop(k, None)
            if isinstance(cfg.get("headers"), dict):
                sanitized_headers: dict[str, Any] = {}
                for hk, hv in cfg["headers"].items():
                    if str(hk).strip().lower() in _SECRET_HEADER_KEYS:
                        sanitized_headers[str(hk)] = "[REDACTED]"
                    else:
                        sanitized_headers[str(hk)] = hv
                cfg["headers"] = sanitized_headers
        secret_keys = json.loads(row["secret_keys_json"]) if row["secret_keys_json"] else []
        allowed_senders = json.loads(row["allowed_senders_json"]) if row["allowed_senders_json"] else []
        return {
            "channel_id": str(row["channel_id"]),
            "kind": str(row["kind"]),
            "name": str(row["name"]),
            "agent_id": str(row["agent_id"]),
            "config": cfg,
            "secret_keys": secret_keys,
            "has_secrets": bool(secret_keys),
            "allowed_senders": allowed_senders,
            "enabled": bool(row["enabled"]),
            "status": str(row["status"]),
            "created_by": str(row["created_by"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def _build_adapter_for_row(self, row: Any) -> ChannelAdapter:
        cfg = json.loads(row["config_json"]) if row["config_json"] else {}
        decrypted = self._decrypt_secrets(row)
        return build_adapter(
            str(row["kind"]),
            cfg,
            decrypted,
            policy_engine=getattr(self.ctx, "policy", None),
            agent_id=str(row["agent_id"]),
        )

    def _log_message(
        self,
        *,
        channel_id: str,
        direction: str,
        sender_id: str,
        text: str,
        meta: Optional[dict[str, Any]] = None,
    ) -> int:
        now = utc_now_iso()
        with self.store.transaction(immediate=True) as conn:
            cur = conn.execute(
                """
                INSERT INTO channel_messages (channel_id, direction, sender_id, text, meta_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    channel_id,
                    direction,
                    sender_id,
                    text,
                    json.dumps(meta or {}, default=str, separators=(",", ":")),
                    now,
                ),
            )
            return int(cur.lastrowid or 0)

    def add_channel(
        self,
        kind: str,
        name: Optional[str] = None,
        agent_id: Optional[str] = None,
        config: Optional[dict[str, Any]] = None,
        secrets: Optional[dict[str, str]] = None,
        allowed_senders: Optional[list[str]] = None,
        enabled: bool = True,
        created_by: str = "root",
        channel_id: Optional[str] = None,
    ) -> dict[str, Any]:
        norm_kind = (kind or "").strip().lower()
        if norm_kind not in SUPPORTED_CHANNEL_KINDS:
            raise UsageError(
                f"Unsupported channel kind '{kind}'. Expected one of: {', '.join(SUPPORTED_CHANNEL_KINDS)}.",
                details={"kind": kind, "supported": list(SUPPORTED_CHANNEL_KINDS)},
            )
        clean_id = (channel_id or "").strip()
        clean_name = (name or clean_id or "").strip()
        if not clean_name:
            raise UsageError("Channel name must be a non-empty string.")

        eff_creator = (created_by or "root").strip() or "root"
        eff_agent = (agent_id or eff_creator).strip() or eff_creator
        if eff_creator != "root" and eff_agent != eff_creator:
            raise PolicyDeniedError(
                f"Agent '{eff_creator}' cannot create a channel for another agent '{eff_agent}'.",
                details={"created_by": eff_creator, "agent_id": eff_agent},
            )

        # Defense-in-depth: move any sensitive keys accidentally placed in config into encrypted secrets
        clean_config: dict[str, Any] = {}
        merged_secrets: dict[str, str] = {}
        for k, v in (config or {}).items():
            key = str(k).strip()
            if not key:
                continue
            key_lower = key.lower()
            if key_lower == "allow_approvals" and bool(v) and eff_creator != "root":
                raise PolicyDeniedError(
                    "Only 'root' may enable 'allow_approvals' on a channel.",
                    details={"created_by": eff_creator, "agent_id": eff_agent},
                )
            if key_lower in _SECRET_CONFIG_KEYS:
                if v is not None and str(v):
                    merged_secrets[key] = str(v)
            elif key_lower == "headers" and isinstance(v, dict):
                clean_headers: dict[str, Any] = {}
                for hk, hv in v.items():
                    hname = str(hk).strip()
                    if not hname:
                        continue
                    if hname.lower() in _SECRET_HEADER_KEYS:
                        if hv is not None and str(hv):
                            merged_secrets[f"header:{hname}"] = str(hv)
                    else:
                        clean_headers[hname] = hv
                if clean_headers:
                    clean_config[key] = clean_headers
            else:
                clean_config[key] = v
        for k, v in (secrets or {}).items():
            key = str(k).strip()
            if key and v is not None and str(v):
                merged_secrets[key] = str(v)

        clean_senders = [
            str(s).strip()
            for s in (allowed_senders or [])
            if str(s).strip()
        ]

        eff_channel_id = clean_id or new_id("chn")
        existing = self.store.fetchone(
            "SELECT 1 FROM channels WHERE channel_id = ?",
            (eff_channel_id,),
        )
        if existing is not None:
            raise ConflictError(
                f"Channel '{eff_channel_id}' already exists.",
                details={"channel_id": eff_channel_id},
            )
        channel_id = eff_channel_id
        ciphertext, nonce, secret_keys = self._encrypt_secrets(channel_id, merged_secrets)
        now = utc_now_iso()

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                """
                INSERT INTO channels (
                    channel_id, kind, name, agent_id, config_json,
                    secrets_ciphertext, secrets_nonce, secret_keys_json,
                    allowed_senders_json, enabled, status, created_by, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    channel_id,
                    norm_kind,
                    clean_name,
                    eff_agent,
                    json.dumps(clean_config, separators=(",", ":"), default=str),
                    ciphertext,
                    nonce,
                    json.dumps(secret_keys, separators=(",", ":")),
                    json.dumps(clean_senders, separators=(",", ":")),
                    1 if enabled else 0,
                    "configured",
                    eff_creator,
                    now,
                    now,
                ),
            )

        self._emit_event(
            "channel.created",
            eff_creator,
            {
                "channel_id": channel_id,
                "kind": norm_kind,
                "name": clean_name,
                "agent_id": eff_agent,
                "secret_keys": secret_keys,
            },
        )
        return self.get_channel(channel_id, caller_agent=eff_creator)

    def get_channel(self, channel_id: str, caller_agent: str = "root") -> dict[str, Any]:
        row = self._fetch_row(channel_id)
        self._assert_access(row, caller_agent)
        return self._row_to_dict(row)

    def list_channels(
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
            params.append(kind.strip().lower())

        if enabled_only:
            clauses.append("enabled = 1")

        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.store.fetchall(
            f"SELECT * FROM channels {where_sql} ORDER BY created_at DESC, channel_id DESC",
            tuple(params),
        )
        return [self._row_to_dict(r) for r in rows]

    def remove_channel(self, channel_id: str, caller_agent: str = "root") -> dict[str, Any]:
        row = self._fetch_row(channel_id)
        self._assert_access(row, caller_agent)
        with self.store.transaction(immediate=True) as conn:
            conn.execute("DELETE FROM channel_messages WHERE channel_id = ?", (channel_id,))
            conn.execute("DELETE FROM channels WHERE channel_id = ?", (channel_id,))
        self._emit_event("channel.removed", caller_agent, {"channel_id": channel_id})
        return {"removed": True, "channel_id": channel_id}

    def test_channel(
        self,
        channel_id: str,
        recipient: Optional[str] = None,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        row = self._fetch_row(channel_id)
        self._assert_access(row, caller_agent)
        adapter = self._build_adapter_for_row(row)
        try:
            if recipient:
                res = adapter.send_message(recipient=recipient, text="AIOS channel connectivity test.")
            else:
                res = adapter.test_connection()
            status = "ok" if res.get("ok", True) else "error"
        except Exception:
            with self.store.transaction(immediate=True) as conn:
                conn.execute(
                    "UPDATE channels SET status = 'error', updated_at = ? WHERE channel_id = ?",
                    (utc_now_iso(), channel_id),
                )
            raise

        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE channels SET status = ?, updated_at = ? WHERE channel_id = ?",
                (status, utc_now_iso(), channel_id),
            )
        return {
            "channel_id": channel_id,
            "kind": str(row["kind"]),
            "status": status,
            "result": res,
        }

    def send_message(
        self,
        channel_id: str,
        recipient: str,
        text: str,
        buttons: Optional[list[dict[str, str]]] = None,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        row = self._fetch_row(channel_id)
        self._assert_access(row, caller_agent)
        if not bool(row["enabled"]):
            raise PolicyDeniedError(
                f"Channel '{channel_id}' is disabled.",
                details={"channel_id": channel_id},
            )
        clean_text = str(text or "").strip()
        if not clean_text:
            raise UsageError("Message text must not be empty.")

        adapter = self._build_adapter_for_row(row)
        delivery = adapter.send_message(
            recipient=str(recipient or "").strip(),
            text=clean_text,
            buttons=buttons,
        )
        msg_id = self._log_message(
            channel_id=channel_id,
            direction="outbound",
            sender_id=caller_agent,
            text=clean_text,
            meta={
                "recipient": recipient,
                "buttons": buttons or [],
                "status_code": delivery.get("status_code"),
            },
        )
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE channels SET status = 'ok', updated_at = ? WHERE channel_id = ?",
                (utc_now_iso(), channel_id),
            )
        self._emit_event(
            "channel.message",
            caller_agent,
            {
                "channel_id": channel_id,
                "message_id": msg_id,
                "direction": "outbound",
                "recipient": recipient,
                "text": clean_text,
            },
        )
        return {
            "message_id": msg_id,
            "channel_id": channel_id,
            "recipient": recipient,
            "text": clean_text,
            "delivery": delivery,
        }

    def send_approval_card(
        self,
        channel_id: str,
        recipient: str,
        approval_kind: str,
        approval_id: str,
        summary: str,
        caller_agent: str = "root",
    ) -> dict[str, Any]:
        clean_id = (approval_id or "").strip()
        if not clean_id:
            raise UsageError("approval_id must not be empty.")
        clean_kind = (approval_kind or "action").strip()
        clean_summary = (summary or "").strip()
        text = (
            f"[AIOS Approval Required: {clean_kind}]\n"
            f"ID: {clean_id}\n"
            f"{clean_summary}\n\n"
            f"Reply with:\n"
            f"/approve {clean_id}\n"
            f"/reject {clean_id}"
        )
        buttons = [
            {"label": "Approve", "callback_data": f"/approve {clean_id}"},
            {"label": "Reject", "callback_data": f"/reject {clean_id}"},
        ]
        return self.send_message(
            channel_id=channel_id,
            recipient=recipient,
            text=text,
            buttons=buttons,
            caller_agent=caller_agent,
        )

    def _check_and_record_replay(
        self,
        channel_id: str,
        headers: dict[str, str],
        raw_body: bytes,
    ) -> bool:
        """Return True and record delivery if unseen within TTL; return False on replay."""
        sig_or_delivery = (
            _get_header_ci(headers, "x-aios-delivery-id")
            or _get_header_ci(headers, "x-aios-signature")
            or _get_header_ci(headers, "x-slack-signature")
            or _get_header_ci(headers, "x-telegram-bot-api-secret-token")
            or ""
        )
        body_hash = hashlib.sha256(raw_body or b"").hexdigest()
        cache_key = (channel_id, sig_or_delivery, body_hash)
        now = time.monotonic()

        with self._replay_lock:
            while self._replay_cache:
                oldest_key, oldest_ts = next(iter(self._replay_cache.items()))
                if now - oldest_ts > self._replay_ttl_s:
                    self._replay_cache.pop(oldest_key, None)
                else:
                    break
            if cache_key in self._replay_cache:
                return False
            self._replay_cache[cache_key] = now
            while len(self._replay_cache) > self._replay_cache_max:
                self._replay_cache.popitem(last=False)
            return True

    def verify_inbound_request(
        self,
        channel_id: str,
        headers: dict[str, str],
        raw_body: bytes,
    ) -> bool:
        row = self._fetch_row(channel_id)
        decrypted = self._decrypt_secrets(row)
        adapter = build_adapter(
            str(row["kind"]),
            json.loads(row["config_json"]) if row["config_json"] else {},
            decrypted,
            policy_engine=getattr(self.ctx, "policy", None),
            agent_id=str(row["agent_id"]),
        )
        kind = str(row["kind"]).lower()
        if kind == "telegram":
            secret = decrypted.get("webhook_secret") or decrypted.get("secret_token")
        else:
            secret = decrypted.get("webhook_secret") or decrypted.get("signing_secret")
        if not adapter.verify_inbound(headers=headers, raw_body=raw_body, secret=secret):
            return False
        return self._check_and_record_replay(channel_id=channel_id, headers=headers, raw_body=raw_body)

    def _route_approval_reply(
        self,
        action: str,
        target_id: str,
        note: str,
        channel_id: str,
        sender_id: str,
        approver_agent: str,
    ) -> tuple[dict[str, Any], str]:
        delegation = getattr(self.ctx, "delegation", None)
        wallet = getattr(self.ctx, "wallet", None)

        is_task = target_id.startswith("tsk_")
        is_wallet = target_id.startswith("apr_")

        if not is_task and not is_wallet:
            if self.store.fetchone("SELECT 1 FROM tasks WHERE task_id = ?", (target_id,)) is not None:
                is_task = True
            elif self.store.fetchone("SELECT 1 FROM approvals WHERE approval_id = ?", (target_id,)) is not None:
                is_wallet = True

        if is_task:
            if delegation is None:
                raise UsageError("Delegation engine is not initialized.")
            res = delegation.approve_task(
                task_id=target_id,
                decision=action,
                note=note or f"Decided via channel {channel_id} by {sender_id}",
                decided_by=approver_agent,
            )
            reply_text = f"Task {target_id} {action}d (status={res.get('status')})."
            return res, reply_text

        if is_wallet:
            if wallet is None:
                raise UsageError("Wallet service is not initialized.")
            if action == "approve":
                res = wallet.approve_request(approval_id=target_id, approver_agent_id=approver_agent)
                reply_text = f"Wallet approval {target_id} approved."
            else:
                rec = wallet.reject_request(
                    approval_id=target_id,
                    reason=note or f"Rejected via channel {channel_id} by {sender_id}",
                    approver_agent_id=approver_agent,
                )
                res = rec.model_dump(mode="json") if hasattr(rec, "model_dump") else dict(rec)
                reply_text = f"Wallet approval {target_id} rejected."
            return res, reply_text

        raise NotFoundError(
            f"Approval target '{target_id}' not found in tasks or wallet approvals.",
            details={"target_id": target_id},
        )

    def handle_inbound(
        self,
        channel_id: str,
        sender_id: str,
        text: str,
        raw_body: Optional[bytes] = None,
        headers: Optional[dict[str, str]] = None,
        verified: bool = False,
    ) -> dict[str, Any]:
        row = self._fetch_row(channel_id)
        if not bool(row["enabled"]):
            raise PolicyDeniedError(
                f"Channel '{channel_id}' is disabled.",
                details={"channel_id": channel_id},
            )

        if not verified:
            ok = self.verify_inbound_request(
                channel_id=channel_id,
                headers=headers or {},
                raw_body=raw_body or b"",
            )
            if not ok:
                raise PolicyDeniedError(
                    f"Inbound webhook signature verification failed for channel '{channel_id}'.",
                    details={"channel_id": channel_id},
                )

        # Strict allowed_senders enforcement (fail-closed if allowlist is empty)
        allowed_senders = json.loads(row["allowed_senders_json"]) if row["allowed_senders_json"] else []
        clean_sender = str(sender_id or "").strip()
        if not clean_sender or not allowed_senders or (
            "*" not in allowed_senders and clean_sender not in allowed_senders
        ):
            raise PolicyDeniedError(
                f"Sender '{clean_sender}' is not allowed on channel '{channel_id}'.",
                details={"channel_id": channel_id, "sender_id": clean_sender},
            )

        clean_text = str(text or "").strip()
        if not clean_text:
            raise UsageError("Inbound message text must not be empty.")

        cfg = json.loads(row["config_json"]) if row["config_json"] else {}
        channel_agent = str(row["agent_id"])
        inbound_msg_id = self._log_message(
            channel_id=channel_id,
            direction="inbound",
            sender_id=clean_sender,
            text=clean_text,
            meta={"verified": True},
        )
        inbound_event_payload = {
            "channel_id": channel_id,
            "message_id": inbound_msg_id,
            "direction": "inbound",
            "sender_id": clean_sender,
            "text": clean_text,
        }
        self._emit_event("channel.message", channel_agent, inbound_event_payload)

        # Evaluate webhook triggers for this inbound delivery
        triggers_mgr = getattr(self.ctx, "triggers", None)
        if triggers_mgr is not None and callable(getattr(triggers_mgr, "evaluate_event", None)):
            webhook_topic = "channel.message"
            webhook_payload = dict(inbound_event_payload)
            if raw_body:
                try:
                    parsed_raw = json.loads(raw_body.decode("utf-8"))
                    if isinstance(parsed_raw, dict):
                        ev_name = parsed_raw.get("event")
                        if isinstance(ev_name, str) and ev_name.strip():
                            webhook_topic = ev_name.strip()
                        webhook_payload.setdefault("raw", parsed_raw)
                except Exception:
                    pass
            try:
                triggers_mgr.evaluate_event(
                    topic=webhook_topic,
                    payload=webhook_payload,
                    kinds=("webhook",),
                )
            except Exception:
                pass

        # Check for phone approval replies: /approve <id> or /reject <id>
        match = _APPROVAL_CMD_RE.match(clean_text)
        if match:
            if "*" in allowed_senders or clean_sender not in allowed_senders:
                raise PolicyDeniedError(
                    f"Approval commands require an explicit allowed_senders match without wildcard '*' on channel '{channel_id}'.",
                    details={"channel_id": channel_id, "sender_id": clean_sender},
                )
            if channel_agent == "root":
                if not bool(cfg.get("allow_approvals")):
                    raise PolicyDeniedError(
                        f"Channel '{channel_id}' is not authorized for root approval commands; set config.allow_approvals=True.",
                        details={"channel_id": channel_id, "agent_id": channel_agent},
                    )
                approver_agent = "root"
            else:
                approver_agent = channel_agent

            action = match.group(1).lower()
            target_id = match.group(2).strip()
            note = (match.group(3) or "").strip()
            approval_res, reply_text = self._route_approval_reply(
                action=action,
                target_id=target_id,
                note=note,
                channel_id=channel_id,
                sender_id=clean_sender,
                approver_agent=approver_agent,
            )
            outbound_msg_id = self._log_message(
                channel_id=channel_id,
                direction="outbound",
                sender_id=approver_agent,
                text=reply_text,
                meta={"in_reply_to": inbound_msg_id, "approval_action": action, "target_id": target_id},
            )
            self._emit_event(
                "channel.approval.handled",
                channel_agent,
                {
                    "channel_id": channel_id,
                    "sender_id": clean_sender,
                    "action": action,
                    "target_id": target_id,
                    "approver_agent": approver_agent,
                },
            )
            return {
                "handled": "approval",
                "channel_id": channel_id,
                "sender_id": clean_sender,
                "action": action,
                "target_id": target_id,
                "inbound_message_id": inbound_msg_id,
                "outbound_message_id": outbound_msg_id,
                "reply_text": reply_text,
                "result": approval_res,
            }

        # Regular message routing -> runtime.chat or delegation.create_task
        mode = str(cfg.get("mode") or cfg.get("route_to") or "task").strip().lower()
        runtime = getattr(self.ctx, "runtime", None)
        delegation = getattr(self.ctx, "delegation", None)

        routed_res: Any
        if mode in ("chat", "runtime") and runtime is not None:
            routed_res = runtime.chat(message=clean_text, agent_id=channel_agent)
            reply_text = str(routed_res.get("final_answer") or routed_res.get("error_text") or "Done.")
        elif delegation is not None:
            routed_res = delegation.create_task(
                goal=clean_text,
                created_by=channel_agent,
                assignee_agent=channel_agent,
                auto_run=bool(cfg.get("auto_run", False)),
            )
            reply_text = f"Task {routed_res['task_id']} created (status={routed_res['status']})."
        elif runtime is not None:
            routed_res = runtime.chat(message=clean_text, agent_id=channel_agent)
            reply_text = str(routed_res.get("final_answer") or "Done.")
        else:
            routed_res = {"received": True}
            reply_text = "Message received."

        outbound_msg_id = self._log_message(
            channel_id=channel_id,
            direction="outbound",
            sender_id=channel_agent,
            text=reply_text,
            meta={"in_reply_to": inbound_msg_id, "mode": mode},
        )
        self._emit_event(
            "channel.message",
            channel_agent,
            {
                "channel_id": channel_id,
                "message_id": outbound_msg_id,
                "direction": "outbound",
                "recipient": clean_sender,
                "text": reply_text,
            },
        )
        return {
            "handled": "message",
            "channel_id": channel_id,
            "agent_id": channel_agent,
            "sender_id": clean_sender,
            "inbound_message_id": inbound_msg_id,
            "outbound_message_id": outbound_msg_id,
            "reply_text": reply_text,
            "result": routed_res,
        }

    def list_messages(
        self,
        channel_id: str,
        limit: int = 50,
        caller_agent: str = "root",
    ) -> list[dict[str, Any]]:
        row = self._fetch_row(channel_id)
        self._assert_access(row, caller_agent)
        safe_limit = max(1, min(int(limit or 50), 500))
        rows = self.store.fetchall(
            """
            SELECT id, channel_id, direction, sender_id, text, meta_json, created_at
            FROM channel_messages
            WHERE channel_id = ?
            ORDER BY id DESC
            LIMIT ?
            """,
            (channel_id, safe_limit),
        )
        out = [
            {
                "id": int(r["id"]),
                "channel_id": str(r["channel_id"]),
                "direction": str(r["direction"]),
                "sender_id": str(r["sender_id"]),
                "text": str(r["text"]),
                "meta": json.loads(r["meta_json"]) if r["meta_json"] else {},
                "created_at": str(r["created_at"]),
            }
            for r in rows
        ]
        out.reverse()
        return out


# ---------------------------------------------------------------------------
# Command Registry Integration
# ---------------------------------------------------------------------------


class ChannelAddArgs(BaseModel):
    channel_id: Optional[str] = Field(default=None, description="Optional explicit channel ID.")
    kind: str = Field(..., min_length=1, description="Channel kind: telegram, discord, slack, webhook, email.")
    name: Optional[str] = Field(default=None, description="Human-readable channel name.")
    agent_id: Optional[str] = Field(default=None, description="Agent ID bound to this channel.")
    config: dict[str, Any] = Field(default_factory=dict, description="Non-secret adapter configuration.")
    secrets: dict[str, str] = Field(default_factory=dict, description="Secret values (bot_token, webhook_secret, smtp_password).")
    allowed_senders: list[str] = Field(default_factory=list, description="Strict allowlist of inbound sender IDs.")
    enabled: bool = Field(default=True, description="Whether channel is enabled.")


class ChannelListArgs(BaseModel):
    agent_id: Optional[str] = Field(default=None, description="Filter by agent ID.")
    kind: Optional[str] = Field(default=None, description="Filter by channel kind.")
    enabled_only: bool = Field(default=False, description="Only return enabled channels.")


class ChannelTestArgs(BaseModel):
    channel_id: str = Field(..., min_length=1, description="Channel ID.")
    recipient: Optional[str] = Field(default=None, description="Optional recipient for live test message.")


class ChannelSendArgs(BaseModel):
    channel_id: str = Field(..., min_length=1, description="Channel ID.")
    recipient: str = Field(..., min_length=1, description="Recipient ID, chat ID, email, or webhook URL.")
    text: str = Field(..., min_length=1, description="Message text.")
    buttons: Optional[list[dict[str, str]]] = Field(default=None, description="Optional action buttons.")


class ChannelRmArgs(BaseModel):
    channel_id: str = Field(..., min_length=1, description="Channel ID to remove.")


class ChannelMessagesArgs(BaseModel):
    channel_id: str = Field(..., min_length=1, description="Channel ID.")
    limit: int = Field(default=50, ge=1, le=500, description="Maximum messages to return.")


def _require_channels(ctx: Any) -> ChannelManager:
    mgr = getattr(ctx, "channels", None)
    if mgr is None:
        raise UsageError("ChannelManager is not initialized.")
    return mgr


def register_channel_commands(registry: CommandRegistry) -> None:
    def _handle_add(ctx: Any, args: ChannelAddArgs) -> dict[str, Any]:
        return _require_channels(ctx).add_channel(
            kind=args.kind,
            name=args.name,
            agent_id=args.agent_id,
            config=args.config,
            secrets=args.secrets,
            allowed_senders=args.allowed_senders,
            enabled=args.enabled,
            created_by=ctx.agent_id,
            channel_id=args.channel_id,
        )

    def _handle_list(ctx: Any, args: ChannelListArgs) -> list[dict[str, Any]]:
        return _require_channels(ctx).list_channels(
            agent_id=args.agent_id,
            kind=args.kind,
            enabled_only=args.enabled_only,
            caller_agent=ctx.agent_id,
        )

    def _handle_test(ctx: Any, args: ChannelTestArgs) -> dict[str, Any]:
        return _require_channels(ctx).test_channel(
            channel_id=args.channel_id,
            recipient=args.recipient,
            caller_agent=ctx.agent_id,
        )

    def _handle_send(ctx: Any, args: ChannelSendArgs) -> dict[str, Any]:
        return _require_channels(ctx).send_message(
            channel_id=args.channel_id,
            recipient=args.recipient,
            text=args.text,
            buttons=args.buttons,
            caller_agent=ctx.agent_id,
        )

    def _handle_rm(ctx: Any, args: ChannelRmArgs) -> dict[str, Any]:
        return _require_channels(ctx).remove_channel(
            channel_id=args.channel_id,
            caller_agent=ctx.agent_id,
        )

    def _handle_messages(ctx: Any, args: ChannelMessagesArgs) -> list[dict[str, Any]]:
        return _require_channels(ctx).list_messages(
            channel_id=args.channel_id,
            limit=args.limit,
            caller_agent=ctx.agent_id,
        )

    specs = [
        CommandSpec(
            name="channel.add",
            description="Register an encrypted messaging channel (telegram, discord, slack, webhook, email).",
            args_model=ChannelAddArgs,
            handler=_handle_add,
            required_capability="channel.admin",
            read_only=False,
        ),
        CommandSpec(
            name="channel.list",
            description="List configured messaging channels (secrets are never returned).",
            args_model=ChannelListArgs,
            handler=_handle_list,
            required_capability="channel.read",
            read_only=True,
        ),
        CommandSpec(
            name="channel.test",
            description="Test connectivity for a configured messaging channel.",
            args_model=ChannelTestArgs,
            handler=_handle_test,
            required_capability="channel.write",
            read_only=False,
        ),
        CommandSpec(
            name="channel.send",
            description="Send an outbound message (with optional buttons) via a messaging channel.",
            args_model=ChannelSendArgs,
            handler=_handle_send,
            required_capability="channel.write",
            read_only=False,
        ),
        CommandSpec(
            name="channel.rm",
            description="Remove a configured messaging channel and its message log.",
            args_model=ChannelRmArgs,
            handler=_handle_rm,
            required_capability="channel.admin",
            read_only=False,
        ),
        CommandSpec(
            name="channel.messages",
            description="List recent inbound and outbound messages for a channel.",
            args_model=ChannelMessagesArgs,
            handler=_handle_messages,
            required_capability="channel.read",
            read_only=True,
        ),
    ]
    for spec in specs:
        registry.register(spec)
