from __future__ import annotations

import hashlib
import hmac
import http.client
import json
import smtplib
import socket
import ssl
import time
from abc import ABC, abstractmethod
from email.message import EmailMessage
from typing import Any, Optional
from urllib.parse import urlparse

from aios.core.errors import PolicyDeniedError, ProviderError, UsageError
from aios.core.models import utc_now_iso
from aios.kernel.network_guard import (
    _PinnedHTTPConnection,
    _PinnedHTTPSConnection,
    _is_cloud_metadata_or_link_local,
    _is_disallowed_private_ip,
    _normalize_ip,
    _read_capped_body,
    validate_url_and_resolve,
)

SUPPORTED_CHANNEL_KINDS: tuple[str, ...] = (
    "telegram",
    "discord",
    "slack",
    "webhook",
    "email",
)

_REDIRECT_STATUSES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_MAX_TIMESTAMP_SKEW_S: int = 300
_MAX_HTTP_RESPONSE_BYTES: int = 1024 * 1024


def _get_header_ci(headers: dict[str, str], name: str) -> str:
    target = name.lower()
    for k, v in (headers or {}).items():
        if str(k).lower() == target:
            return str(v or "").strip()
    return ""


def compute_hmac_sha256_signature(
    raw_body: bytes,
    secret: str,
    *,
    timestamp: Optional[str | int] = None,
) -> str:
    """Compute ``sha256=<hex>`` HMAC signature over ``raw_body`` (or ``<timestamp>.<raw_body>``)."""
    msg = f"{timestamp}.".encode("utf-8") + raw_body if timestamp is not None else raw_body
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_hmac_sha256_signature(
    headers: dict[str, str],
    raw_body: bytes,
    secret: Optional[str],
    *,
    header_name: str = "x-aios-signature",
    max_skew_s: int = _MAX_TIMESTAMP_SKEW_S,
) -> bool:
    """Constant-time verification of ``X-AIOS-Signature: sha256=<hex>`` with optional ``X-AIOS-Timestamp``."""
    if not secret:
        return False
    presented = _get_header_ci(headers, header_name)
    if not presented:
        return False
    ts_header = _get_header_ci(headers, "x-aios-timestamp")
    if ts_header:
        try:
            ts_val = int(ts_header)
        except ValueError:
            return False
        if abs(time.time() - ts_val) > max_skew_s:
            return False
        expected = compute_hmac_sha256_signature(raw_body, secret, timestamp=ts_header)
        return hmac.compare_digest(presented.lower(), expected.lower())
    expected = compute_hmac_sha256_signature(raw_body, secret)
    return hmac.compare_digest(presented.lower(), expected.lower())


def _validate_http_url(url: str) -> str:
    clean = (url or "").strip()
    if not clean:
        raise UsageError("Channel HTTP URL must not be empty.")
    parsed = urlparse(clean)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise UsageError(
            f"Invalid channel HTTP URL '{clean}'. Expected http:// or https://.",
            details={"url": clean},
        )
    return clean


def _validate_smtp_host(
    smtp_host: str,
    smtp_port: int,
    *,
    policy_engine: Any = None,
    agent_id: str = "root",
    allow_private: Optional[bool] = None,
) -> str:
    """Resolve and validate SMTP host against network_guard SSRF and policy rules; returns pinned IP."""
    host = (smtp_host or "").strip()
    if not host:
        raise UsageError("Email channel requires 'smtp_host' in config.")

    if allow_private is not None:
        effective_allow_private = bool(allow_private)
    elif policy_engine is not None and hasattr(policy_engine, "get_policy"):
        policy = policy_engine.get_policy(agent_id)
        effective_allow_private = bool(getattr(policy, "allow_private_network", False))
    else:
        effective_allow_private = False

    if policy_engine is not None and hasattr(policy_engine, "check_domain"):
        host_for_url = f"[{host}]" if ":" in host else host
        policy_engine.check_domain(agent_id, f"http://{host_for_url}:{smtp_port}")

    try:
        addr_infos = socket.getaddrinfo(host, smtp_port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise PolicyDeniedError(
            f"Failed to resolve SMTP host '{host}': {exc}",
            details={"agent_id": agent_id, "smtp_host": host, "smtp_port": smtp_port},
        ) from exc

    resolved_ips: list[str] = []
    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            ip_obj = _normalize_ip(raw_ip)
        except ValueError:
            continue

        if _is_cloud_metadata_or_link_local(ip_obj):
            raise PolicyDeniedError(
                f"SMTP access to link-local/metadata IP '{ip_obj}' is unconditionally blocked.",
                details={"agent_id": agent_id, "smtp_host": host, "ip": str(ip_obj)},
            )

        if not effective_allow_private and _is_disallowed_private_ip(ip_obj):
            raise PolicyDeniedError(
                f"SMTP access to private/loopback/reserved IP '{ip_obj}' is blocked by policy.",
                details={
                    "agent_id": agent_id,
                    "smtp_host": host,
                    "ip": str(ip_obj),
                    "allow_private_network": False,
                },
            )

        ip_str = str(ip_obj)
        if ip_str not in resolved_ips:
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise PolicyDeniedError(
            f"No usable IP addresses resolved for SMTP host '{host}'.",
            details={"agent_id": agent_id, "smtp_host": host},
        )
    return resolved_ips[0]


class _PinnedSMTP(smtplib.SMTP):
    """SMTP client that dials a pre-resolved pinned IP without re-resolving DNS."""

    def __init__(self, pinned_ip: str, host: str, port: int, timeout: float) -> None:
        self._pinned_ip = pinned_ip
        super().__init__(host=host, port=port, timeout=timeout)

    def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
        return socket.create_connection((self._pinned_ip, port), timeout, self.source_address)


class _PinnedSMTP_SSL(smtplib.SMTP_SSL):
    """SMTP_SSL client that dials a pre-resolved pinned IP while preserving TLS SNI hostname."""

    def __init__(
        self,
        pinned_ip: str,
        host: str,
        port: int,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        self._pinned_ip = pinned_ip
        super().__init__(host=host, port=port, timeout=timeout, context=context)

    def _get_socket(self, host: str, port: int, timeout: float) -> socket.socket:
        raw = socket.create_connection((self._pinned_ip, port), timeout, self.source_address)
        return self.context.wrap_socket(raw, server_hostname=self._host)


def _http_request_json(
    url: str,
    *,
    method: str = "POST",
    payload: Optional[dict[str, Any]] = None,
    raw_body: Optional[bytes] = None,
    headers: Optional[dict[str, str]] = None,
    timeout: float = 15.0,
    policy_engine: Any = None,
    agent_id: str = "root",
    allow_private: Optional[bool] = None,
    max_response_bytes: int = _MAX_HTTP_RESPONSE_BYTES,
) -> dict[str, Any]:
    target_url = _validate_http_url(url)
    eff_allow_private = False if (policy_engine is None and allow_private is None) else allow_private
    target = validate_url_and_resolve(
        policy_engine,
        agent_id=agent_id,
        url=target_url,
        allow_private=eff_allow_private,
    )

    req_headers: dict[str, str] = {
        "User-Agent": "AIOS-ChannelAdapter/1.0",
        "Accept": "application/json",
    }
    if headers:
        for k, v in headers.items():
            if str(k).lower() == "host":
                continue
            req_headers[str(k)] = str(v)
    req_headers["Host"] = target.host_header

    body_bytes: Optional[bytes] = None
    if raw_body is not None:
        body_bytes = raw_body
        req_headers.setdefault("Content-Type", "application/json")
    elif payload is not None:
        body_bytes = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")

    conn: http.client.HTTPConnection
    if target.scheme == "https":
        conn = _PinnedHTTPSConnection(
            pinned_ip=target.ip,
            server_hostname=target.hostname,
            port=target.port,
            timeout=timeout,
            context=ssl.create_default_context(),
        )
    else:
        conn = _PinnedHTTPConnection(
            pinned_ip=target.ip,
            host=target.hostname,
            port=target.port,
            timeout=timeout,
        )

    try:
        conn.request(method.upper(), target.path_and_query, body=body_bytes, headers=req_headers)
        resp = conn.getresponse()
        status_code = int(resp.status)
        reason = resp.reason
        location = resp.getheader("Location")
        resp_raw = _read_capped_body(resp, max_response_bytes)
    except (http.client.HTTPException, ssl.SSLError, socket.timeout, OSError) as exc:
        raise ProviderError(
            f"Channel HTTP connection error: {exc}",
            retryable=True,
            details={"reason": str(exc)},
        ) from exc
    finally:
        try:
            conn.close()
        except Exception:
            pass

    if status_code in _REDIRECT_STATUSES:
        raise ProviderError(
            f"Channel HTTP request received redirect status {status_code} (automatic redirects are disabled).",
            retryable=False,
            details={"status_code": status_code, "location": location},
        )

    text_body = resp_raw.decode("utf-8", errors="replace")
    if status_code >= 400:
        err_body = text_body[:500]
        raise ProviderError(
            f"Channel HTTP request failed with status {status_code}: {err_body or reason}",
            retryable=status_code >= 500 or status_code == 429,
            details={"status_code": status_code, "body": err_body},
        )

    parsed_body: Any
    if text_body.strip():
        try:
            parsed_body = json.loads(text_body)
        except ValueError:
            parsed_body = text_body
    else:
        parsed_body = {}

    return {
        "ok": 200 <= status_code < 300,
        "status_code": status_code,
        "body": parsed_body,
    }


class ChannelAdapter(ABC):
    """Abstract base class for pure-stdlib AIOS messaging channel adapters."""

    kind: str = ""

    def __init__(
        self,
        config: dict[str, Any],
        secrets: dict[str, str],
        *,
        policy_engine: Any = None,
        agent_id: str = "root",
    ) -> None:
        self.config = dict(config or {})
        self.secrets = dict(secrets or {})
        self.policy_engine = policy_engine
        self.agent_id = (agent_id or "root").strip() or "root"

    @abstractmethod
    def send_message(
        self,
        recipient: str,
        text: str,
        buttons: Optional[list[dict[str, str]]] = None,
    ) -> dict[str, Any]:
        """Deliver a message (and optional approval/action buttons) to recipient."""

    @abstractmethod
    def verify_inbound(
        self,
        headers: dict[str, str],
        raw_body: bytes,
        secret: Optional[str],
    ) -> bool:
        """Verify authenticity of an inbound webhook request."""

    def test_connection(self) -> dict[str, Any]:
        """Perform a lightweight connectivity or configuration check."""
        return {"ok": True, "kind": self.kind}


class TelegramAdapter(ChannelAdapter):
    """Telegram Bot API adapter using pure-stdlib HTTP."""

    kind = "telegram"

    def _api_base(self) -> str:
        return str(self.config.get("api_base_url") or "https://api.telegram.org").rstrip("/")

    def _bot_token(self) -> str:
        token = str(self.secrets.get("bot_token") or "").strip()
        if not token:
            raise UsageError("Telegram channel requires 'bot_token' secret.")
        return token

    def send_message(
        self,
        recipient: str,
        text: str,
        buttons: Optional[list[dict[str, str]]] = None,
    ) -> dict[str, Any]:
        chat_id = str(recipient or self.config.get("default_chat_id") or "").strip()
        if not chat_id:
            raise UsageError("Telegram send_message requires a recipient chat_id.")
        token = self._bot_token()
        url = f"{self._api_base()}/bot{token}/sendMessage"
        payload: dict[str, Any] = {
            "chat_id": chat_id,
            "text": text,
        }
        if self.config.get("parse_mode"):
            payload["parse_mode"] = str(self.config["parse_mode"])
        if buttons:
            row = [
                {
                    "text": str(btn.get("label") or btn.get("text") or "Action"),
                    "callback_data": str(
                        btn.get("callback_data")
                        or btn.get("value")
                        or btn.get("label")
                        or ""
                    ),
                }
                for btn in buttons
            ]
            payload["reply_markup"] = {"inline_keyboard": [row]}
        timeout = float(self.config.get("timeout_s") or 15.0)
        return _http_request_json(
            url,
            method="POST",
            payload=payload,
            timeout=timeout,
            policy_engine=self.policy_engine,
            agent_id=self.agent_id,
        )

    def verify_inbound(
        self,
        headers: dict[str, str],
        raw_body: bytes,
        secret: Optional[str],
    ) -> bool:
        if not secret:
            return False
        presented = _get_header_ci(headers, "x-telegram-bot-api-secret-token")
        if not presented:
            return False
        return hmac.compare_digest(presented, secret)

    def test_connection(self) -> dict[str, Any]:
        token = self._bot_token()
        url = f"{self._api_base()}/bot{token}/getMe"
        timeout = float(self.config.get("timeout_s") or 10.0)
        return _http_request_json(
            url,
            method="GET",
            timeout=timeout,
            policy_engine=self.policy_engine,
            agent_id=self.agent_id,
        )


class DiscordAdapter(ChannelAdapter):
    """Discord webhook or Bot REST API adapter using pure-stdlib HTTP."""

    kind = "discord"

    def _api_base(self) -> str:
        return str(self.config.get("api_base_url") or "https://discord.com/api/v10").rstrip("/")

    def send_message(
        self,
        recipient: str,
        text: str,
        buttons: Optional[list[dict[str, str]]] = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"content": text}
        if buttons:
            components = []
            for idx, btn in enumerate(buttons[:5]):
                label = str(btn.get("label") or btn.get("text") or f"Action {idx + 1}")
                custom_id = str(btn.get("callback_data") or btn.get("value") or label)[:100]
                style = 3 if label.lower().startswith("approve") else 4 if label.lower().startswith("reject") else 1
                components.append(
                    {
                        "type": 2,
                        "style": style,
                        "label": label[:80],
                        "custom_id": custom_id,
                    }
                )
            payload["components"] = [{"type": 1, "components": components}]

        timeout = float(self.config.get("timeout_s") or 15.0)
        webhook_url = str(self.secrets.get("webhook_url") or self.config.get("webhook_url") or "").strip()
        if webhook_url:
            return _http_request_json(
                webhook_url,
                method="POST",
                payload=payload,
                timeout=timeout,
                policy_engine=self.policy_engine,
                agent_id=self.agent_id,
            )

        bot_token = str(self.secrets.get("bot_token") or "").strip()
        channel_id = str(recipient or self.config.get("default_channel_id") or "").strip()
        if not bot_token or not channel_id:
            raise UsageError("Discord channel requires either 'webhook_url' or ('bot_token' + recipient channel_id).")
        url = f"{self._api_base()}/channels/{channel_id}/messages"
        return _http_request_json(
            url,
            method="POST",
            payload=payload,
            headers={"Authorization": f"Bot {bot_token}"},
            timeout=timeout,
            policy_engine=self.policy_engine,
            agent_id=self.agent_id,
        )

    def verify_inbound(
        self,
        headers: dict[str, str],
        raw_body: bytes,
        secret: Optional[str],
    ) -> bool:
        return verify_hmac_sha256_signature(headers, raw_body, secret)

    def test_connection(self) -> dict[str, Any]:
        webhook_url = str(self.secrets.get("webhook_url") or self.config.get("webhook_url") or "").strip()
        if webhook_url:
            _validate_http_url(webhook_url)
            validate_url_and_resolve(
                self.policy_engine,
                agent_id=self.agent_id,
                url=webhook_url,
                allow_private=(False if self.policy_engine is None else None),
            )
            return {"ok": True, "kind": self.kind, "mode": "webhook"}
        bot_token = str(self.secrets.get("bot_token") or "").strip()
        if not bot_token:
            raise UsageError("Discord channel requires 'webhook_url' or 'bot_token'.")
        url = f"{self._api_base()}/users/@me"
        return _http_request_json(
            url,
            method="GET",
            headers={"Authorization": f"Bot {bot_token}"},
            timeout=float(self.config.get("timeout_s") or 10.0),
            policy_engine=self.policy_engine,
            agent_id=self.agent_id,
        )


class SlackAdapter(ChannelAdapter):
    """Slack Incoming Webhook or Web API (chat.postMessage) adapter."""

    kind = "slack"

    def _api_base(self) -> str:
        return str(self.config.get("api_base_url") or "https://slack.com/api").rstrip("/")

    def send_message(
        self,
        recipient: str,
        text: str,
        buttons: Optional[list[dict[str, str]]] = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {"text": text}
        if buttons:
            elements = [
                {
                    "type": "button",
                    "text": {
                        "type": "plain_text",
                        "text": str(btn.get("label") or btn.get("text") or "Action")[:75],
                    },
                    "value": str(btn.get("callback_data") or btn.get("value") or ""),
                    "action_id": f"aios_btn_{idx}",
                }
                for idx, btn in enumerate(buttons[:5])
            ]
            payload["blocks"] = [
                {"type": "section", "text": {"type": "mrkdwn", "text": text}},
                {"type": "actions", "elements": elements},
            ]

        timeout = float(self.config.get("timeout_s") or 15.0)
        webhook_url = str(self.secrets.get("webhook_url") or self.config.get("webhook_url") or "").strip()
        if webhook_url:
            return _http_request_json(
                webhook_url,
                method="POST",
                payload=payload,
                timeout=timeout,
                policy_engine=self.policy_engine,
                agent_id=self.agent_id,
            )

        bot_token = str(self.secrets.get("bot_token") or "").strip()
        channel = str(recipient or self.config.get("default_channel") or "").strip()
        if not bot_token or not channel:
            raise UsageError("Slack channel requires either 'webhook_url' or ('bot_token' + recipient channel).")
        payload["channel"] = channel
        url = f"{self._api_base()}/chat.postMessage"
        return _http_request_json(
            url,
            method="POST",
            payload=payload,
            headers={"Authorization": f"Bearer {bot_token}"},
            timeout=timeout,
            policy_engine=self.policy_engine,
            agent_id=self.agent_id,
        )

    def verify_inbound(
        self,
        headers: dict[str, str],
        raw_body: bytes,
        secret: Optional[str],
    ) -> bool:
        if not secret:
            return False
        slack_sig = _get_header_ci(headers, "x-slack-signature")
        slack_ts = _get_header_ci(headers, "x-slack-request-timestamp")
        if slack_sig or slack_ts:
            if not slack_sig or not slack_ts:
                return False
            try:
                ts_val = int(slack_ts)
            except ValueError:
                return False
            if abs(time.time() - ts_val) > _MAX_TIMESTAMP_SKEW_S:
                return False
            basestring = b"v0:" + slack_ts.encode("utf-8") + b":" + raw_body
            expected = "v0=" + hmac.new(secret.encode("utf-8"), basestring, hashlib.sha256).hexdigest()
            return hmac.compare_digest(slack_sig, expected)
        return verify_hmac_sha256_signature(headers, raw_body, secret)

    def test_connection(self) -> dict[str, Any]:
        webhook_url = str(self.secrets.get("webhook_url") or self.config.get("webhook_url") or "").strip()
        if webhook_url:
            _validate_http_url(webhook_url)
            validate_url_and_resolve(
                self.policy_engine,
                agent_id=self.agent_id,
                url=webhook_url,
                allow_private=(False if self.policy_engine is None else None),
            )
            return {"ok": True, "kind": self.kind, "mode": "webhook"}
        bot_token = str(self.secrets.get("bot_token") or "").strip()
        if not bot_token:
            raise UsageError("Slack channel requires 'webhook_url' or 'bot_token'.")
        url = f"{self._api_base()}/auth.test"
        return _http_request_json(
            url,
            method="POST",
            payload={},
            headers={"Authorization": f"Bearer {bot_token}"},
            timeout=float(self.config.get("timeout_s") or 10.0),
            policy_engine=self.policy_engine,
            agent_id=self.agent_id,
        )


class WebhookAdapter(ChannelAdapter):
    """Generic signed JSON webhook adapter (HMAC-SHA256 in X-AIOS-Signature)."""

    kind = "webhook"

    def send_message(
        self,
        recipient: str,
        text: str,
        buttons: Optional[list[dict[str, str]]] = None,
    ) -> dict[str, Any]:
        target_url = str(self.secrets.get("webhook_url") or self.config.get("url") or "").strip()
        if not target_url and recipient.startswith(("http://", "https://")):
            target_url = recipient
        target_url = _validate_http_url(target_url)

        payload: dict[str, Any] = {
            "recipient": recipient,
            "text": text,
            "buttons": buttons or [],
            "timestamp": utc_now_iso(),
        }
        raw_body = json.dumps(payload, separators=(",", ":"), default=str).encode("utf-8")

        headers: dict[str, str] = {}
        custom_headers = self.config.get("headers")
        if isinstance(custom_headers, dict):
            for k, v in custom_headers.items():
                headers[str(k)] = str(v)
        for sk, sv in self.secrets.items():
            if sk.startswith("header:") and sv:
                hdr_name = sk[len("header:") :].strip()
                if hdr_name:
                    headers[hdr_name] = str(sv)

        secret = str(self.secrets.get("webhook_secret") or self.secrets.get("signing_secret") or "").strip()
        if secret:
            headers["X-AIOS-Signature"] = compute_hmac_sha256_signature(raw_body, secret)

        timeout = float(self.config.get("timeout_s") or 15.0)
        return _http_request_json(
            target_url,
            method="POST",
            raw_body=raw_body,
            headers=headers,
            timeout=timeout,
            policy_engine=self.policy_engine,
            agent_id=self.agent_id,
        )

    def verify_inbound(
        self,
        headers: dict[str, str],
        raw_body: bytes,
        secret: Optional[str],
    ) -> bool:
        return verify_hmac_sha256_signature(headers, raw_body, secret)

    def test_connection(self) -> dict[str, Any]:
        target_url = str(self.secrets.get("webhook_url") or self.config.get("url") or "").strip()
        if target_url:
            _validate_http_url(target_url)
            validate_url_and_resolve(
                self.policy_engine,
                agent_id=self.agent_id,
                url=target_url,
                allow_private=(False if self.policy_engine is None else None),
            )
        return {"ok": True, "kind": self.kind, "url": str(self.config.get("url") or "") or None}


class EmailAdapter(ChannelAdapter):
    """Pure-stdlib SMTP email adapter with DNS-pinned SSRF protection."""

    kind = "email"

    def send_message(
        self,
        recipient: str,
        text: str,
        buttons: Optional[list[dict[str, str]]] = None,
    ) -> dict[str, Any]:
        smtp_host = str(self.config.get("smtp_host") or "").strip()
        if not smtp_host:
            raise UsageError("Email channel requires 'smtp_host' in config.")
        smtp_port = int(self.config.get("smtp_port") or 587)
        pinned_ip = _validate_smtp_host(
            smtp_host,
            smtp_port,
            policy_engine=self.policy_engine,
            agent_id=self.agent_id,
        )
        smtp_user = str(self.config.get("smtp_user") or "").strip()
        smtp_password = str(self.secrets.get("smtp_password") or "").strip()
        from_addr = str(self.config.get("from_addr") or smtp_user or "aios@localhost").strip()
        to_addr = str(recipient or self.config.get("default_recipient") or "").strip()
        if not to_addr:
            raise UsageError("Email send_message requires a recipient email address.")

        body = text
        if buttons:
            actions = "\n".join(
                f"- {b.get('label', 'Action')}: {b.get('callback_data', '')}" for b in buttons
            )
            body = f"{text}\n\nActions:\n{actions}"

        msg = EmailMessage()
        msg["Subject"] = str(self.config.get("subject") or "AIOS Notification")
        msg["From"] = from_addr
        msg["To"] = to_addr
        msg.set_content(body)

        use_tls = bool(self.config.get("use_tls", smtp_port != 25))
        use_ssl = bool(self.config.get("use_ssl", smtp_port == 465))
        timeout = float(self.config.get("timeout_s") or 15.0)
        ssl_ctx = ssl.create_default_context()

        try:
            if use_ssl:
                with _PinnedSMTP_SSL(pinned_ip, smtp_host, smtp_port, timeout=timeout, context=ssl_ctx) as server:
                    if smtp_user and smtp_password:
                        server.login(smtp_user, smtp_password)
                    server.send_message(msg)
            else:
                with _PinnedSMTP(pinned_ip, smtp_host, smtp_port, timeout=timeout) as server:
                    if use_tls:
                        server.starttls(context=ssl_ctx)
                    if smtp_user and smtp_password:
                        server.login(smtp_user, smtp_password)
                    server.send_message(msg)
        except (smtplib.SMTPException, OSError) as exc:
            raise ProviderError(
                f"SMTP delivery failed: {exc}",
                retryable=True,
                details={"smtp_host": smtp_host, "smtp_port": smtp_port},
            ) from exc

        return {
            "ok": True,
            "status_code": 250,
            "body": {"from": from_addr, "to": to_addr, "smtp_host": smtp_host},
        }

    def verify_inbound(
        self,
        headers: dict[str, str],
        raw_body: bytes,
        secret: Optional[str],
    ) -> bool:
        return verify_hmac_sha256_signature(headers, raw_body, secret)

    def test_connection(self) -> dict[str, Any]:
        smtp_host = str(self.config.get("smtp_host") or "").strip()
        if not smtp_host:
            raise UsageError("Email channel requires 'smtp_host' in config.")
        smtp_port = int(self.config.get("smtp_port") or 587)
        _validate_smtp_host(
            smtp_host,
            smtp_port,
            policy_engine=self.policy_engine,
            agent_id=self.agent_id,
        )
        return {"ok": True, "kind": self.kind, "smtp_host": smtp_host, "smtp_port": smtp_port}


_ADAPTER_CLASSES: dict[str, type[ChannelAdapter]] = {
    "telegram": TelegramAdapter,
    "discord": DiscordAdapter,
    "slack": SlackAdapter,
    "webhook": WebhookAdapter,
    "email": EmailAdapter,
}


def build_adapter(
    kind: str,
    config: dict[str, Any],
    secrets: dict[str, str],
    *,
    policy_engine: Any = None,
    agent_id: str = "root",
) -> ChannelAdapter:
    norm = (kind or "").strip().lower()
    cls = _ADAPTER_CLASSES.get(norm)
    if cls is None:
        raise UsageError(
            f"Unsupported channel kind '{kind}'. Expected one of: {', '.join(SUPPORTED_CHANNEL_KINDS)}.",
            details={"kind": kind, "supported": list(SUPPORTED_CHANNEL_KINDS)},
        )
    return cls(
        config=config,
        secrets=secrets,
        policy_engine=policy_engine,
        agent_id=agent_id,
    )
