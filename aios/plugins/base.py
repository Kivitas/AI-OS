from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Optional

from pydantic import BaseModel


class PluginMeta(BaseModel):
    name: str
    version: str = "0.1.0"
    description: str = ""
    author: str = "aios"
    builtin: bool = False


class AIOSPlugin(ABC):
    meta: PluginMeta

    def __init__(self, meta: Optional[PluginMeta] = None) -> None:
        if meta is not None:
            self.meta = meta
        elif not hasattr(self, "meta"):
            raise TypeError(
                f"{type(self).__name__} must define 'meta' or pass PluginMeta to __init__."
            )

    @abstractmethod
    def register(self, registry: Any, ctx: Any = None) -> None:
        """Register plugin commands with the kernel/registry."""
        raise NotImplementedError
