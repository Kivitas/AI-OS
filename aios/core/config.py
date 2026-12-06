from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional

from pydantic import BaseModel, Field, model_validator

DEFAULT_PLAYWRIGHT_CHROME = "/opt/ms-playwright/chromium-1255/chrome-linux64/chrome"


def _resolve_home_dir(home: Optional[str | Path] = None) -> Path:
    if home is not None and str(home).strip() != "":
        return Path(home).expanduser().resolve()
    env_home = os.environ.get("AIOS_HOME")
    if env_home and env_home.strip() != "":
        return Path(env_home).expanduser().resolve()
    return (Path.home() / ".aios").expanduser().resolve()


def _detect_browser_executable() -> Optional[str]:
    env_browser = os.environ.get("AIOS_BROWSER_EXECUTABLE")
    if env_browser and env_browser.strip() != "":
        return env_browser.strip()
    if Path(DEFAULT_PLAYWRIGHT_CHROME).exists():
        return DEFAULT_PLAYWRIGHT_CHROME
    return None


class AIOSConfig(BaseModel):
    """Configuration and filesystem layout for AIOS."""

    home_dir: Path = Field(default_factory=_resolve_home_dir)
    db_path: Path = Field(default=Path())
    vault_path: Path = Field(default=Path())
    socket_path: Path = Field(default=Path())
    daemon_info_path: Path = Field(default=Path())
    pid_path: Path = Field(default=Path())
    logs_dir: Path = Field(default=Path())
    plugins_dir: Path = Field(default=Path())
    browser_dir: Path = Field(default=Path())
    browser_executable: Optional[str] = Field(default_factory=_detect_browser_executable)
    default_agent: str = "root"

    @model_validator(mode="before")
    @classmethod
    def _populate_derived_paths(cls, data: Any) -> Any:
        if not isinstance(data, dict):
            return data

        values = dict(data)
        raw_home = values.get("home_dir")
        if raw_home is None:
            home_dir = _resolve_home_dir()
        else:
            home_dir = Path(raw_home).expanduser().resolve()
        values["home_dir"] = home_dir

        derived_defaults: dict[str, Path] = {
            "db_path": home_dir / "aios.db",
            "vault_path": home_dir / "vault.json",
            "socket_path": home_dir / "daemon.sock",
            "daemon_info_path": home_dir / "daemon.json",
            "pid_path": home_dir / "daemon.pid",
            "logs_dir": home_dir / "logs",
            "plugins_dir": home_dir / "plugins",
            "browser_dir": home_dir / "browser",
        }
        for field_name, default_path in derived_defaults.items():
            if field_name not in values or values[field_name] is None:
                values[field_name] = default_path
            else:
                values[field_name] = Path(values[field_name]).expanduser().resolve()

        if "browser_executable" not in values:
            values["browser_executable"] = _detect_browser_executable()

        return values

    def ensure_dirs(self) -> None:
        """Create required AIOS directories with secure permissions."""
        self.home_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(self.home_dir, 0o700)
        self.logs_dir.mkdir(parents=True, exist_ok=True)
        self.plugins_dir.mkdir(parents=True, exist_ok=True)
        self.browser_dir.mkdir(parents=True, exist_ok=True)

    @classmethod
    def from_env(cls, home: Optional[str] = None) -> "AIOSConfig":
        """Build an AIOSConfig from environment variables and an optional home override."""
        return cls(home_dir=_resolve_home_dir(home))
