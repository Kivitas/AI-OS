from __future__ import annotations

import json
import os
import shutil
from pathlib import Path
from typing import Any, Optional

from aios.harnesses.base import (
    HarnessAdapter,
    HarnessLaunchSpec,
    HarnessProfile,
    inject_pythonpath,
    scrub_provider_env,
    write_secure_env_file,
    write_secure_file,
)


class OpenClawAdapter(HarnessAdapter):
    """Adapter for OpenClaw (openclaw.json + .env)."""

    kind = "openclaw"

    def detect(self) -> dict[str, Any]:
        binary = shutil.which("openclaw")
        default_cfg = Path.home() / ".openclaw" / "openclaw.json"
        return {
            "kind": self.kind,
            "installed": binary is not None,
            "binary": binary,
            "default_config_path": str(default_cfg),
            "default_config_exists": default_cfg.exists(),
            "install_instructions": self.install_instructions(),
        }

    def install_instructions(self) -> str:
        return "npm install -g openclaw@latest"

    def generate_config(self, profile: HarnessProfile) -> dict[str, Any]:
        profile.config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(profile.config_dir, 0o700)
        except OSError:
            pass

        config_path = profile.config_dir / "openclaw.json"
        existing: dict[str, Any] = {}
        if config_path.exists():
            try:
                loaded = json.loads(config_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    existing = loaded
            except (OSError, json.JSONDecodeError):
                existing = {}

        mcp_env: dict[str, str] = {"AIOS_AGENT_TOKEN": profile.agent_token}
        if profile.aios_home:
            mcp_env["AIOS_HOME"] = profile.aios_home

        mcp_section = dict(existing.get("mcp") or {})
        mcp_servers = dict(mcp_section.get("servers") or {})
        mcp_servers["aios"] = {
            "command": profile.mcp_command,
            "args": list(profile.mcp_args),
            "env": mcp_env,
        }
        if profile.mcp_url:
            mcp_servers["aios_http"] = {
                "url": profile.mcp_url,
                "transport": "streamable-http",
                "headers": {"Authorization": f"Bearer {profile.agent_token}"},
            }
        mcp_section["servers"] = mcp_servers
        existing["mcp"] = mcp_section

        model_id = profile.model_spec or "default"
        if model_id.startswith("aios/"):
            model_id = model_id[len("aios/"):]
        models_section = dict(existing.get("models") or {})
        providers = dict(models_section.get("providers") or {})
        providers["aios"] = {
            "baseUrl": profile.gateway_url,
            "apiKey": profile.agent_token,
            "api": "openai-completions",
            "models": [{"id": model_id, "name": model_id}],
        }
        models_section["providers"] = providers
        existing["models"] = models_section

        agents_section = dict(existing.get("agents") or {})
        defaults = dict(agents_section.get("defaults") or {})
        defaults["model"] = {"primary": f"aios/{model_id}"}
        agents_section["defaults"] = defaults
        existing["agents"] = agents_section

        write_secure_file(
            config_path,
            json.dumps(existing, indent=2, sort_keys=False) + "\n",
            mode=0o600,
        )

        env_values: dict[str, str] = {
            "AIOS_AGENT_TOKEN": profile.agent_token,
            "OPENAI_BASE_URL": profile.gateway_url,
            "OPENAI_API_KEY": profile.agent_token,
            "AIOS_AGENT_ID": profile.agent_id,
            "AIOS_HARNESS_ID": profile.harness_id,
            "OPENCLAW_CONFIG_DIR": str(profile.config_dir),
            "OPENCLAW_CONFIG_PATH": str(config_path),
            "OPENCLAW_STATE_DIR": str(profile.config_dir / "state"),
        }
        if profile.aios_home:
            env_values["AIOS_HOME"] = profile.aios_home

        env_path = profile.config_dir / ".env"
        write_secure_env_file(env_path, env_values)

        return {
            "config_path": str(config_path),
            "env_path": str(env_path),
            "files": [str(config_path), str(env_path)],
        }

    def build_launch_spec(
        self,
        profile: HarnessProfile,
        task_prompt: Optional[str] = None,
    ) -> HarnessLaunchSpec:
        executable = profile.command or shutil.which("openclaw") or "openclaw"
        cmd = [executable, *profile.args]
        if task_prompt:
            if not profile.args:
                cmd.extend(["agent", "--local", f"--message={task_prompt}"])
            else:
                cmd.extend(["--", task_prompt])

        env = scrub_provider_env()
        env["OPENCLAW_CONFIG_DIR"] = str(profile.config_dir)
        env["OPENCLAW_CONFIG_PATH"] = str(profile.config_dir / "openclaw.json")
        env["OPENCLAW_STATE_DIR"] = str(profile.config_dir / "state")
        env["OPENAI_BASE_URL"] = profile.gateway_url
        env["OPENAI_API_KEY"] = profile.agent_token
        env["AIOS_AGENT_TOKEN"] = profile.agent_token
        env["AIOS_AGENT_ID"] = profile.agent_id
        env["AIOS_HARNESS_ID"] = profile.harness_id
        if profile.aios_home:
            env["AIOS_HOME"] = profile.aios_home
        if task_prompt:
            env["AIOS_TASK_PROMPT"] = task_prompt
        inject_pythonpath(env)

        cwd = profile.workdir or str(profile.config_dir)
        return HarnessLaunchSpec(cmd=cmd, env=env, cwd=cwd)
