from __future__ import annotations

import os
import shutil
from pathlib import Path
from typing import Any, Optional

from aios.harnesses.base import (
    HarnessAdapter,
    HarnessLaunchSpec,
    HarnessProfile,
    dump_yaml,
    inject_pythonpath,
    scrub_provider_env,
    write_secure_env_file,
    write_secure_file,
)


class HermesAdapter(HarnessAdapter):
    """Adapter for Nous Research Hermes Agent (config.yaml + .env)."""

    kind = "hermes"

    def detect(self) -> dict[str, Any]:
        binary = shutil.which("hermes")
        default_cfg = Path.home() / ".hermes" / "config.yaml"
        return {
            "kind": self.kind,
            "installed": binary is not None,
            "binary": binary,
            "default_config_path": str(default_cfg),
            "default_config_exists": default_cfg.exists(),
            "install_instructions": self.install_instructions(),
        }

    def install_instructions(self) -> str:
        return "curl -fsSL https://raw.githubusercontent.com/NousResearch/hermes-agent/main/scripts/install.sh | bash"

    def generate_config(self, profile: HarnessProfile) -> dict[str, Any]:
        profile.config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(profile.config_dir, 0o700)
        except OSError:
            pass

        mcp_env: dict[str, str] = {"AIOS_AGENT_TOKEN": profile.agent_token}
        if profile.aios_home:
            mcp_env["AIOS_HOME"] = profile.aios_home

        mcp_servers: dict[str, Any] = {
            "aios": {
                "command": profile.mcp_command,
                "args": list(profile.mcp_args),
                "env": mcp_env,
            }
        }
        if profile.mcp_url:
            mcp_servers["aios_http"] = {
                "url": profile.mcp_url,
                "transport": "http",
                "headers": {"Authorization": f"Bearer {profile.agent_token}"},
            }

        cfg: dict[str, Any] = {
            "model": {
                "default": profile.model_spec or "default",
                "provider": "custom",
                "base_url": profile.gateway_url,
                "api_key": profile.agent_token,
            },
            "mcp_servers": mcp_servers,
        }

        config_path = profile.config_dir / "config.yaml"
        write_secure_file(config_path, dump_yaml(cfg) + "\n", mode=0o600)

        env_values: dict[str, str] = {
            "OPENAI_BASE_URL": profile.gateway_url,
            "OPENAI_API_KEY": profile.agent_token,
            "AIOS_AGENT_TOKEN": profile.agent_token,
            "AIOS_AGENT_ID": profile.agent_id,
            "AIOS_HARNESS_ID": profile.harness_id,
            "HERMES_HOME": str(profile.config_dir),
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
        executable = profile.command or shutil.which("hermes") or "hermes"
        cmd = [executable, *profile.args]
        if task_prompt:
            if not profile.args:
                cmd.extend(["chat", f"--query={task_prompt}"])
            else:
                cmd.append(f"--query={task_prompt}")

        env = scrub_provider_env()
        env["HERMES_HOME"] = str(profile.config_dir)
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
