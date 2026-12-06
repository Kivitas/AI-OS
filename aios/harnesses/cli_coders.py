from __future__ import annotations

import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any, Optional

from aios.core.errors import UsageError
from aios.harnesses.base import (
    HarnessAdapter,
    HarnessLaunchSpec,
    HarnessProfile,
    inject_pythonpath,
    scrub_provider_env,
    write_secure_env_file,
    write_secure_file,
)


def _write_mcp_config(profile: HarnessProfile) -> Path:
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

    mcp_path = profile.config_dir / "mcp_config.json"
    write_secure_file(
        mcp_path,
        json.dumps({"mcpServers": mcp_servers}, indent=2) + "\n",
        mode=0o600,
    )
    return mcp_path


class ClaudeCodeAdapter(HarnessAdapter):
    """Adapter for Anthropic Claude Code CLI."""

    kind = "claude_code"

    def detect(self) -> dict[str, Any]:
        binary = shutil.which("claude")
        default_cfg = Path.home() / ".claude.json"
        return {
            "kind": self.kind,
            "installed": binary is not None,
            "binary": binary,
            "default_config_path": str(default_cfg),
            "default_config_exists": default_cfg.exists(),
            "install_instructions": self.install_instructions(),
        }

    def install_instructions(self) -> str:
        return "npm install -g @anthropic-ai/claude-code"

    def generate_config(self, profile: HarnessProfile) -> dict[str, Any]:
        profile.config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(profile.config_dir, 0o700)
        except OSError:
            pass

        mcp_path = _write_mcp_config(profile)
        env_values: dict[str, str] = {
            "AIOS_AGENT_TOKEN": profile.agent_token,
            "OPENAI_BASE_URL": profile.gateway_url,
            "OPENAI_API_KEY": profile.agent_token,
            "ANTHROPIC_BASE_URL": profile.gateway_url,
            "ANTHROPIC_API_KEY": profile.agent_token,
            "AIOS_AGENT_ID": profile.agent_id,
            "AIOS_HARNESS_ID": profile.harness_id,
            "AIOS_MCP_CONFIG": str(mcp_path),
        }
        if profile.aios_home:
            env_values["AIOS_HOME"] = profile.aios_home
        env_path = profile.config_dir / ".env"
        write_secure_env_file(env_path, env_values)

        return {
            "config_path": str(mcp_path),
            "env_path": str(env_path),
            "files": [str(mcp_path), str(env_path)],
        }

    def build_launch_spec(
        self,
        profile: HarnessProfile,
        task_prompt: Optional[str] = None,
    ) -> HarnessLaunchSpec:
        executable = profile.command or shutil.which("claude") or "claude"
        mcp_path = profile.config_dir / "mcp_config.json"
        cmd = [executable, "--mcp-config", str(mcp_path), *profile.args]
        if task_prompt:
            cmd.extend(["-p", "--", task_prompt])

        env = scrub_provider_env()
        env["AIOS_AGENT_TOKEN"] = profile.agent_token
        env["OPENAI_BASE_URL"] = profile.gateway_url
        env["OPENAI_API_KEY"] = profile.agent_token
        env["ANTHROPIC_BASE_URL"] = profile.gateway_url
        env["ANTHROPIC_API_KEY"] = profile.agent_token
        env["AIOS_AGENT_ID"] = profile.agent_id
        env["AIOS_HARNESS_ID"] = profile.harness_id
        env["AIOS_MCP_CONFIG"] = str(mcp_path)
        if profile.aios_home:
            env["AIOS_HOME"] = profile.aios_home
        if task_prompt:
            env["AIOS_TASK_PROMPT"] = task_prompt
        inject_pythonpath(env)

        cwd = profile.workdir or str(profile.config_dir)
        return HarnessLaunchSpec(cmd=cmd, env=env, cwd=cwd)


class CodexAdapter(HarnessAdapter):
    """Adapter for OpenAI Codex CLI."""

    kind = "codex"

    def detect(self) -> dict[str, Any]:
        binary = shutil.which("codex")
        default_cfg = Path.home() / ".codex" / "config.toml"
        return {
            "kind": self.kind,
            "installed": binary is not None,
            "binary": binary,
            "default_config_path": str(default_cfg),
            "default_config_exists": default_cfg.exists(),
            "install_instructions": self.install_instructions(),
        }

    def install_instructions(self) -> str:
        return "npm install -g @openai/codex"

    def generate_config(self, profile: HarnessProfile) -> dict[str, Any]:
        profile.config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(profile.config_dir, 0o700)
        except OSError:
            pass

        model_val = json.dumps(profile.model_spec or "default")
        base_url_val = json.dumps(profile.gateway_url)
        mcp_cmd_val = json.dumps(profile.mcp_command)
        mcp_args_val = json.dumps(list(profile.mcp_args))
        toml_lines = [
            f"model = {model_val}",
            'model_provider = "aios"',
            "",
            "[model_providers.aios]",
            'name = "AIOS Gateway"',
            f"base_url = {base_url_val}",
            'env_key = "AIOS_AGENT_TOKEN"',
            "",
            "[mcp_servers.aios]",
            f"command = {mcp_cmd_val}",
            f"args = {mcp_args_val}",
            "",
        ]
        toml_path = profile.config_dir / "config.toml"
        write_secure_file(toml_path, "\n".join(toml_lines), mode=0o600)

        mcp_path = _write_mcp_config(profile)

        env_values: dict[str, str] = {
            "OPENAI_BASE_URL": profile.gateway_url,
            "OPENAI_API_KEY": profile.agent_token,
            "AIOS_AGENT_TOKEN": profile.agent_token,
            "AIOS_AGENT_ID": profile.agent_id,
            "AIOS_HARNESS_ID": profile.harness_id,
            "CODEX_HOME": str(profile.config_dir),
            "AIOS_MCP_CONFIG": str(mcp_path),
        }
        if profile.aios_home:
            env_values["AIOS_HOME"] = profile.aios_home
        env_path = profile.config_dir / ".env"
        write_secure_env_file(env_path, env_values)

        return {
            "config_path": str(toml_path),
            "mcp_config_path": str(mcp_path),
            "env_path": str(env_path),
            "files": [str(toml_path), str(mcp_path), str(env_path)],
        }

    def build_launch_spec(
        self,
        profile: HarnessProfile,
        task_prompt: Optional[str] = None,
    ) -> HarnessLaunchSpec:
        executable = profile.command or shutil.which("codex") or "codex"
        cmd = [executable, *profile.args]
        if task_prompt:
            if not profile.args:
                cmd.extend(["exec", "--", task_prompt])
            else:
                cmd.extend(["--", task_prompt])

        env = scrub_provider_env()
        env["CODEX_HOME"] = str(profile.config_dir)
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


class AiderAdapter(HarnessAdapter):
    """Adapter for Aider AI pair programming CLI (.aider.conf.yml + mcp_config.json + .env)."""

    kind = "aider"

    def detect(self) -> dict[str, Any]:
        binary = shutil.which("aider")
        default_cfg = Path.home() / ".aider.conf.yml"
        return {
            "kind": self.kind,
            "installed": binary is not None,
            "binary": binary,
            "default_config_path": str(default_cfg),
            "default_config_exists": default_cfg.exists(),
            "install_instructions": self.install_instructions(),
        }

    def install_instructions(self) -> str:
        return "python -m pip install aider-chat"

    def generate_config(self, profile: HarnessProfile) -> dict[str, Any]:
        from aios.harnesses.base import dump_yaml

        profile.config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(profile.config_dir, 0o700)
        except OSError:
            pass

        model_name = profile.model_spec or "openai/default"
        aider_cfg: dict[str, Any] = {
            "model": model_name,
            "openai-api-base": profile.gateway_url,
            "openai-api-key": profile.agent_token,
            "auto-commits": False,
            "analytics": False,
            "gitignore": False,
            "check-update": False,
        }
        conf_path = profile.config_dir / ".aider.conf.yml"
        write_secure_file(conf_path, dump_yaml(aider_cfg) + "\n", mode=0o600)

        mcp_path = _write_mcp_config(profile)

        env_values: dict[str, str] = {
            "OPENAI_API_BASE": profile.gateway_url,
            "OPENAI_BASE_URL": profile.gateway_url,
            "OPENAI_API_KEY": profile.agent_token,
            "AIOS_AGENT_TOKEN": profile.agent_token,
            "AIOS_AGENT_ID": profile.agent_id,
            "AIOS_HARNESS_ID": profile.harness_id,
            "AIDER_CONFIG_FILE": str(conf_path),
            "AIOS_MCP_CONFIG": str(mcp_path),
        }
        if profile.aios_home:
            env_values["AIOS_HOME"] = profile.aios_home
        env_path = profile.config_dir / ".env"
        write_secure_env_file(env_path, env_values)

        return {
            "config_path": str(conf_path),
            "mcp_config_path": str(mcp_path),
            "env_path": str(env_path),
            "files": [str(conf_path), str(mcp_path), str(env_path)],
        }

    def build_launch_spec(
        self,
        profile: HarnessProfile,
        task_prompt: Optional[str] = None,
    ) -> HarnessLaunchSpec:
        executable = profile.command or shutil.which("aider") or "aider"
        conf_path = profile.config_dir / ".aider.conf.yml"
        mcp_path = profile.config_dir / "mcp_config.json"
        cmd = [
            executable,
            "--config",
            str(conf_path),
            "--yes-always",
            "--no-auto-commits",
            *profile.args,
        ]
        if task_prompt:
            # Use --message=<prompt> so leading '-' characters in task_prompt cannot be parsed as flags.
            cmd.append(f"--message={task_prompt}")

        env = scrub_provider_env()
        env["OPENAI_API_BASE"] = profile.gateway_url
        env["OPENAI_BASE_URL"] = profile.gateway_url
        env["OPENAI_API_KEY"] = profile.agent_token
        env["AIOS_AGENT_TOKEN"] = profile.agent_token
        env["AIOS_AGENT_ID"] = profile.agent_id
        env["AIOS_HARNESS_ID"] = profile.harness_id
        env["AIDER_CONFIG_FILE"] = str(conf_path)
        env["AIOS_MCP_CONFIG"] = str(mcp_path)
        if profile.aios_home:
            env["AIOS_HOME"] = profile.aios_home
        if task_prompt:
            env["AIOS_TASK_PROMPT"] = task_prompt
        inject_pythonpath(env)

        cwd = profile.workdir or str(profile.config_dir)
        return HarnessLaunchSpec(cmd=cmd, env=env, cwd=cwd)


class GenericHarnessAdapter(HarnessAdapter):
    """Adapter for any custom command/script with auto-generated mcp_config.json and .env."""

    kind = "generic"

    def detect(self) -> dict[str, Any]:
        py = sys.executable or shutil.which("python3")
        return {
            "kind": self.kind,
            "installed": True,
            "binary": py,
            "default_config_path": None,
            "default_config_exists": False,
            "install_instructions": self.install_instructions(),
        }

    def install_instructions(self) -> str:
        return "Provide any executable command or script via command/args (no separate installation required)."

    def generate_config(self, profile: HarnessProfile) -> dict[str, Any]:
        profile.config_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(profile.config_dir, 0o700)
        except OSError:
            pass

        mcp_path = _write_mcp_config(profile)
        env_values: dict[str, str] = {
            "AIOS_AGENT_TOKEN": profile.agent_token,
            "OPENAI_BASE_URL": profile.gateway_url,
            "OPENAI_API_KEY": profile.agent_token,
            "AIOS_AGENT_ID": profile.agent_id,
            "AIOS_HARNESS_ID": profile.harness_id,
            "AIOS_MCP_CONFIG": str(mcp_path),
        }
        if profile.model_spec:
            env_values["AIOS_MODEL"] = profile.model_spec
        if profile.aios_home:
            env_values["AIOS_HOME"] = profile.aios_home

        env_path = profile.config_dir / ".env"
        write_secure_env_file(env_path, env_values)

        return {
            "config_path": str(mcp_path),
            "env_path": str(env_path),
            "files": [str(mcp_path), str(env_path)],
        }

    def build_launch_spec(
        self,
        profile: HarnessProfile,
        task_prompt: Optional[str] = None,
    ) -> HarnessLaunchSpec:
        if not profile.command or not profile.command.strip():
            raise UsageError(
                f"Generic harness '{profile.harness_id}' requires a non-empty command",
                details={"harness_id": profile.harness_id},
            )
        mcp_path = profile.config_dir / "mcp_config.json"
        cmd = [profile.command.strip(), *profile.args]
        if task_prompt and profile.meta.get("pass_prompt_arg"):
            cmd.extend(["--", task_prompt])

        env = scrub_provider_env()
        env["AIOS_AGENT_TOKEN"] = profile.agent_token
        env["OPENAI_BASE_URL"] = profile.gateway_url
        env["OPENAI_API_KEY"] = profile.agent_token
        env["AIOS_AGENT_ID"] = profile.agent_id
        env["AIOS_HARNESS_ID"] = profile.harness_id
        env["AIOS_MCP_CONFIG"] = str(mcp_path)
        if profile.model_spec:
            env["AIOS_MODEL"] = profile.model_spec
        if profile.aios_home:
            env["AIOS_HOME"] = profile.aios_home
        if task_prompt:
            env["AIOS_TASK_PROMPT"] = task_prompt
        inject_pythonpath(env)

        cwd = profile.workdir or str(profile.config_dir)
        return HarnessLaunchSpec(cmd=cmd, env=env, cwd=cwd)
