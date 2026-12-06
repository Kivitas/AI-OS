from __future__ import annotations

from aios.channels.adapters import (
    SUPPORTED_CHANNEL_KINDS,
    ChannelAdapter,
    DiscordAdapter,
    EmailAdapter,
    SlackAdapter,
    TelegramAdapter,
    WebhookAdapter,
    build_adapter,
    compute_hmac_sha256_signature,
    verify_hmac_sha256_signature,
)
from aios.channels.manager import ChannelManager, register_channel_commands
from aios.channels.triggers import (
    SUPPORTED_TRIGGER_KINDS,
    TriggerManager,
    register_trigger_commands,
)

__all__ = [
    "SUPPORTED_CHANNEL_KINDS",
    "SUPPORTED_TRIGGER_KINDS",
    "ChannelAdapter",
    "TelegramAdapter",
    "DiscordAdapter",
    "SlackAdapter",
    "WebhookAdapter",
    "EmailAdapter",
    "build_adapter",
    "compute_hmac_sha256_signature",
    "verify_hmac_sha256_signature",
    "ChannelManager",
    "register_channel_commands",
    "TriggerManager",
    "register_trigger_commands",
]
