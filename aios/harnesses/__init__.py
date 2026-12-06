from __future__ import annotations

from aios.harnesses.base import HarnessAdapter, HarnessLaunchSpec, HarnessProfile, dump_yaml
from aios.harnesses.cli_coders import (
    AiderAdapter,
    ClaudeCodeAdapter,
    CodexAdapter,
    GenericHarnessAdapter,
)
from aios.harnesses.hermes import HermesAdapter
from aios.harnesses.manager import HarnessManager, register_harness_commands
from aios.harnesses.openclaw import OpenClawAdapter

__all__ = [
    "HarnessAdapter",
    "HarnessLaunchSpec",
    "HarnessProfile",
    "HermesAdapter",
    "OpenClawAdapter",
    "ClaudeCodeAdapter",
    "CodexAdapter",
    "AiderAdapter",
    "GenericHarnessAdapter",
    "HarnessManager",
    "dump_yaml",
    "register_harness_commands",
]
