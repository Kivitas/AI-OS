from __future__ import annotations

import os
import shutil
import click
from pathlib import Path
from typing import Optional

from aios.cli.common import get_state, global_options, invoke_command
from aios.core.config import AIOSConfig
from aios.providers.presets import PROVIDER_PRESETS

_LOCAL_DEFAULT_BASE_URL = "http://127.0.0.1:11434/v1"
_SUGGESTED_DEFAULT_MODELS: dict[str, str] = {
    "anthropic": "claude-sonnet-4-20250514",
    "openai": "gpt-4o",
    "google": "gemini-2.5-pro",
    "qwen": "qwen-max",
    "openrouter": "anthropic/claude-sonnet-4",
    "mistral": "mistral-large-latest",
    "nvidia": "meta/llama-3.3-70b-instruct",
    "custom": "llama3",
}


@click.command(name="onboard")
@click.option("--non-interactive", is_flag=True, help="Run non-interactively using provided flags.")
@click.option(
    "--provider",
    type=str,
    help="Provider preset (anthropic, openai, google, qwen, openrouter, mistral, nvidia, custom).",
)
@click.option("--base-url", type=str, help="Custom base URL (required for 'custom' or regional endpoints).")
@click.option("--api-key", type=str, help="API key for the provider.")
@click.option("--model", type=str, help="Default model name.")
@click.option(
    "--local-only",
    is_flag=True,
    help="Configure for local-only mode using the 'custom' OpenAI-compatible preset (no keys).",
)
@global_options
def onboard_cmd(
    non_interactive: bool,
    provider: Optional[str],
    base_url: Optional[str],
    api_key: Optional[str],
    model: Optional[str],
    local_only: bool,
) -> None:
    """Run the interactive AIOS onboarding wizard."""
    click.echo("🚀 Welcome to AIOS — Agentic Operating System Onboarding")

    # 1. Ensure AIOS home directories
    ctx = click.get_current_context()
    state = get_state(ctx)
    config = AIOSConfig(home_dir=Path(state.home)) if state.home else AIOSConfig.from_env()
    config.ensure_dirs()
    click.echo(f"✓ Initialized AIOS home at: {config.home_dir}")

    selected_provider = provider.strip().lower() if provider else None
    selected_base_url = base_url.strip() if base_url else None
    selected_key = api_key
    selected_model = model
    is_local = local_only

    if not non_interactive:
        if not is_local and not selected_provider:
            click.echo("\nSelect your primary LLM provider:")
            choice_keys = list(PROVIDER_PRESETS.keys())
            for idx, key in enumerate(choice_keys, 1):
                p_info = PROVIDER_PRESETS[key]
                click.echo(f"  [{idx}] {p_info.get('name', key)} ({key})")

            choice_idx = click.prompt("Enter choice number", type=int, default=1)
            if 1 <= choice_idx <= len(choice_keys):
                selected_provider = choice_keys[choice_idx - 1]
            else:
                selected_provider = "anthropic"

        if selected_provider == "custom" and not selected_base_url:
            selected_base_url = click.prompt(
                "Enter OpenAI-compatible base URL",
                default=_LOCAL_DEFAULT_BASE_URL,
            )

        if selected_provider and not is_local and not selected_key:
            p_info = PROVIDER_PRESETS.get(selected_provider, {})
            if p_info.get("requires_key", True):
                selected_key = click.prompt(
                    f"Enter API key for {p_info.get('name', selected_provider)}",
                    hide_input=True,
                )

        if not selected_model and selected_provider:
            default_m = _SUGGESTED_DEFAULT_MODELS.get(selected_provider, "gpt-4o")
            selected_model = click.prompt("Default model name", default=default_m)

        if click.confirm("Configure as local-only mode (offline / local OpenAI-compatible server)?", default=is_local):
            is_local = True
    else:
        if is_local and not selected_provider:
            selected_provider = "custom"
        if not selected_provider:
            selected_provider = "openai"
        if selected_provider == "custom" and not selected_base_url:
            selected_base_url = _LOCAL_DEFAULT_BASE_URL
        if not selected_model:
            selected_model = _SUGGESTED_DEFAULT_MODELS.get(selected_provider, "gpt-4o")

    if is_local and selected_provider == "custom" and not selected_base_url:
        selected_base_url = _LOCAL_DEFAULT_BASE_URL

    ctx = click.get_current_context()

    # 2. Add provider & test / sync models
    if selected_provider:
        click.echo(f"\nConfiguring provider '{selected_provider}'...")
        add_args: dict[str, object] = {"provider_id": selected_provider}
        if selected_base_url:
            add_args["base_url"] = selected_base_url
        if selected_key:
            add_args["api_key"] = selected_key
        if is_local or selected_provider == "custom":
            meta_payload: dict[str, object] = {"preset": selected_provider}
            if is_local:
                meta_payload["local"] = True
            add_args["meta"] = meta_payload
        try:
            invoke_command(ctx, "provider.add", add_args, exit_on_finish=False)
        except Exception as e:
            click.echo(f"Warning adding provider: {e}")

        try:
            invoke_command(ctx, "model.sync", {"provider_id": selected_provider}, exit_on_finish=False)
        except Exception as e:
            click.echo(f"Warning syncing models: {e}")

    # 3. Set default route / local_only
    click.echo("Updating routing and default model preferences...")
    try:
        route_args: dict[str, object] = {}
        if selected_model:
            route_args["default_model"] = (
                selected_model if ":" in selected_model else f"{selected_provider}:{selected_model}"
            )
        if is_local:
            route_args["local_only"] = True
        if route_args:
            invoke_command(ctx, "route.set", route_args, exit_on_finish=False)
    except Exception as e:
        click.echo(f"Warning setting route: {e}")

    # 4. Detect harnesses
    click.echo("\nDetecting installed external harnesses...")
    try:
        invoke_command(ctx, "harness.detect", {}, exit_on_finish=False)
    except Exception:
        click.echo("  - Hermes / OpenClaw / Claude Code / Codex: run `aios harness detect`")

    click.echo("\nAIOS Onboarding Complete!")
    click.echo("\nNext steps:")
    click.echo("  - Start Mission Control UI:  aios ui")
    click.echo("  - Start AIOS daemon:         aios daemon start")
    click.echo('  - Run an autonomous goal:    aios run "Hello AIOS!"')


@click.command(name="backup")
@click.argument("output_path", type=click.Path())
@click.option("--passphrase", type=str, help="Passphrase for encrypting the backup archive.")
@global_options
def backup_cmd(output_path: str, passphrase: Optional[str]) -> None:
    """Create an encrypted backup of AIOS home & state."""
    if not passphrase:
        passphrase = click.prompt("Enter encryption passphrase for backup", hide_input=True, confirmation_prompt=True)

    ctx = click.get_current_context()
    invoke_command(ctx, "security.backup", {"output_path": output_path, "passphrase": passphrase})


@click.command(name="restore")
@click.argument("backup_path", type=click.Path(exists=True))
@click.option("--target-home", type=click.Path(), help="Target AIOS home directory.")
@click.option("--passphrase", type=str, help="Passphrase for decrypting the backup archive.")
@click.option("--force", is_flag=True, help="Overwrite existing home state without prompting.")
@global_options
def restore_cmd(backup_path: str, target_home: Optional[str], passphrase: Optional[str], force: bool) -> None:
    """Restore AIOS state from an encrypted backup archive."""
    if not passphrase:
        passphrase = click.prompt("Enter decryption passphrase for backup", hide_input=True)

    if not force:
        if not click.confirm("Restoring will overwrite existing configuration and state. Continue?"):
            click.echo("Restore cancelled.")
            return

    ctx = click.get_current_context()
    resolved_target = target_home or str(AIOSConfig.from_env().home_dir)
    invoke_command(ctx, "security.restore", {
        "backup_path": backup_path,
        "target_home_dir": resolved_target,
        "passphrase": passphrase,
        "force": force,
    })


@click.command(name="service-file")
@click.option("--kind", type=click.Choice(["systemd", "launchd"]), default="systemd", help="Service manager kind.")
@click.option("--output", type=click.Path(), help="Output file path (default prints to stdout).")
@global_options
def service_file_cmd(kind: str, output: Optional[str]) -> None:
    """Generate a hardened systemd service unit or macOS launchd plist for the AIOS daemon."""
    python_path = shutil.which("aios") or "/usr/local/bin/aios"
    user_name = os.environ.get("USER", "aios")

    if kind == "systemd":
        content = f"""[Unit]
Description=AIOS Daemon - Agentic Operating System
After=network.target

[Service]
Type=simple
User={user_name}
ExecStart={python_path} daemon start --foreground
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=%h/.aios

[Install]
WantedBy=default.target
"""
        filename = "aios-daemon.service"
    else:
        content = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>com.kivitas.aios.daemon</string>
    <key>ProgramArguments</key>
    <array>
        <string>{python_path}</string>
        <string>daemon</string>
        <string>start</string>
        <string>--foreground</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>%h/.aios/daemon.log</string>
    <key>StandardErrorPath</key>
    <string>%h/.aios/daemon.err</string>
</dict>
</plist>
"""
        filename = "com.kivitas.aios.plist"

    if output:
        out_path = os.path.abspath(output)
        if os.path.isdir(out_path):
            out_path = os.path.join(out_path, filename)
        with open(out_path, "w", encoding="utf-8") as f:
            f.write(content)
        click.echo(f"✓ Generated {kind} service file at: {out_path}")
    else:
        click.echo(content)
