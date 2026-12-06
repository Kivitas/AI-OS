# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

from aios.box.backend import (
    BoxExecResult,
    BoxSnapshotInfo,
    BoxSpec,
    BoxStats,
    DEFAULT_BOX_IMAGE,
    SandboxBackend,
    VALID_ISOLATION_LEVELS,
    VALID_NETWORK_MODES,
    validate_box_id,
    validate_mount_source,
)
from aios.box.container_backend import ContainerBackend, needs_internal_network
from aios.box.egress_proxy import BoxEgressProxy
from aios.box.local_backend import LocalFallbackBackend
from aios.box.manager import (
    BoxManager,
    ensure_box_schema,
    register_box_commands,
)
from aios.box.network import EgressPolicy

__all__ = [
    "BoxEgressProxy",
    "BoxExecResult",
    "BoxManager",
    "BoxSnapshotInfo",
    "BoxSpec",
    "BoxStats",
    "ContainerBackend",
    "DEFAULT_BOX_IMAGE",
    "EgressPolicy",
    "LocalFallbackBackend",
    "SandboxBackend",
    "VALID_ISOLATION_LEVELS",
    "VALID_NETWORK_MODES",
    "ensure_box_schema",
    "needs_internal_network",
    "register_box_commands",
    "validate_box_id",
    "validate_mount_source",
]
