from __future__ import annotations

import sys
from typing import Any, Optional

import click

from aios.cli.common import global_options, invoke_command
from aios.routing.router import ROUTING_TIERS

_ROUTE_TIER_CHOICES: list[str] = list(
    dict.fromkeys([*ROUTING_TIERS, "balanced", "powerful", "local"])
)


@click.group()
@global_options
def provider() -> None:
    """Manage LLM providers and presets."""
    pass


@provider.command("presets")
@global_options
def provider_presets() -> None:
    """List available provider presets."""
    invoke_command(click.get_current_context(), "provider.presets", {})


@provider.command("add")
@click.argument("provider_id")
@click.option("--kind", default=None, help="Provider kind (openai_compat, anthropic, gemini).")
@click.option("--base-url", help="API base URL.")
@click.option("--api-key", help="API key.")
@click.option("--preset", help="Use settings from a known preset.")
@global_options
def provider_add(
    provider_id: str,
    kind: Optional[str],
    base_url: Optional[str],
    api_key: Optional[str],
    preset: Optional[str],
) -> None:
    """Add or configure an LLM provider."""
    payload: dict[str, Any] = {
        "provider_id": provider_id,
        "base_url": base_url,
        "api_key": api_key,
    }
    if kind is not None:
        payload["kind"] = kind
    if preset is not None:
        payload["preset"] = preset
    invoke_command(
        click.get_current_context(),
        "provider.add",
        payload,
    )


@provider.command("list")
@global_options
def provider_list() -> None:
    """List configured LLM providers."""
    invoke_command(click.get_current_context(), "provider.list", {})


@provider.command("test")
@click.argument("provider_id")
@global_options
def provider_test(provider_id: str) -> None:
    """Test connectivity and auth for a provider."""
    invoke_command(
        click.get_current_context(),
        "provider.test",
        {"provider_id": provider_id},
    )


@provider.command("rotate")
@click.argument("provider_id")
@click.option("--api-key", required=True, help="New API key.")
@global_options
def provider_rotate(provider_id: str, api_key: str) -> None:
    """Rotate API key for a provider."""
    invoke_command(
        click.get_current_context(),
        "provider.rotate",
        {"provider_id": provider_id, "api_key": api_key},
    )


@provider.command("rm")
@click.argument("provider_id")
@global_options
def provider_rm(provider_id: str) -> None:
    """Remove a configured provider."""
    invoke_command(
        click.get_current_context(),
        "provider.rm",
        {"provider_id": provider_id},
    )


@provider.command("embed")
@click.argument("texts", nargs=-1, required=True)
@click.option("--provider", "provider_id", default=None, help="Provider ID.")
@click.option("--model", "model_id", default=None, help="Model ID or provider:model spec.")
@click.option("--model-spec", "model_spec", default=None, help="Explicit provider:model spec.")
@click.option("--no-cache", is_flag=True, default=False, help="Bypass embedding cache.")
@click.option("--no-fallback-local", is_flag=True, default=False, help="Disable local fallback when provider fails.")
@click.option("--local-dim", type=int, default=256, help="Dimension for local fallback embeddings.")
@global_options
def provider_embed(
    texts: tuple[str, ...],
    provider_id: Optional[str],
    model_id: Optional[str],
    model_spec: Optional[str],
    no_cache: bool,
    no_fallback_local: bool,
    local_dim: int,
) -> None:
    """Generate vector embeddings for one or more texts."""
    payload: dict[str, Any] = {
        "texts": list(texts),
        "use_cache": not no_cache,
        "fallback_local": not no_fallback_local,
        "local_dim": local_dim,
    }
    if provider_id:
        payload["provider_id"] = provider_id
    if model_spec:
        payload["model_spec"] = model_spec
    elif model_id:
        if ":" in model_id and not provider_id:
            payload["model_spec"] = model_id
        else:
            payload["model_id"] = model_id
    invoke_command(click.get_current_context(), "provider.embed", payload)


@click.group()
@global_options
def model() -> None:
    """Manage AI models and catalogs."""
    pass


@model.command("sync")
@click.argument("provider_id", required=False)
@global_options
def model_sync(provider_id: Optional[str]) -> None:
    """Sync available models from provider(s)."""
    args = {"provider_id": provider_id} if provider_id else {}
    invoke_command(click.get_current_context(), "model.sync", args)


@model.command("list")
@click.option("--provider", help="Filter by provider ID.")
@click.option("--tools-only", is_flag=True, default=False, help="Only show models supporting tool calls.")
@click.option("--vision-only", is_flag=True, default=False, help="Only show models supporting vision.")
@click.option("--local-only", is_flag=True, default=False, help="Only show models on local providers.")
@click.option("--embeddings-only", is_flag=True, default=False, help="Only show embedding-capable models.")
@global_options
def model_list(
    provider: Optional[str],
    tools_only: bool,
    vision_only: bool,
    local_only: bool,
    embeddings_only: bool,
) -> None:
    """List available models."""
    args: dict[str, Any] = {}
    if provider:
        args["provider_id"] = provider
    if tools_only:
        args["tools_only"] = True
    if vision_only:
        args["vision_only"] = True
    if local_only:
        args["local_only"] = True
    if embeddings_only:
        args["embeddings_only"] = True
    invoke_command(click.get_current_context(), "model.list", args)


@model.command("info")
@click.argument("model_id")
@global_options
def model_info(model_id: str) -> None:
    """Get detailed model specs and pricing."""
    invoke_command(
        click.get_current_context(),
        "model.info",
        {"model_spec": model_id},
    )


@click.command("usage")
@click.option("--by", type=click.Choice(["model", "agent", "provider", "day"]), default="model", help="Grouping dimension.")
@click.option("--agent", help="Filter by agent ID.")
@click.option("--since", help="Start time / duration filter.")
@global_options
def usage_cmd(by: str, agent: Optional[str], since: Optional[str]) -> None:
    """View token usage and cost statistics."""
    args: dict[str, Any] = {"by": by}
    if agent:
        args["agent_id"] = agent
    if since:
        args["since"] = since
    invoke_command(click.get_current_context(), "usage.summary", args)


@click.group()
@global_options
def budget() -> None:
    """Manage spending budgets and limits."""
    pass


@budget.command("set")
@click.option("--agent", help="Agent ID.")
@click.option("--global", "is_global", is_flag=True, help="Set global budget.")
@click.option("--limit-usd", type=float, required=True, help="Budget limit in USD.")
@click.option("--period", type=click.Choice(["day", "daily", "total"]), default="total", help="Budget period.")
@global_options
def budget_set(
    agent: Optional[str],
    is_global: bool,
    limit_usd: float,
    period: str,
) -> None:
    """Set spending budget limit."""
    invoke_command(
        click.get_current_context(),
        "budget.set",
        {
            "agent_id": agent,
            "global": is_global,
            "limit_usd": limit_usd,
            "period": period,
        },
    )


@budget.command("show")
@click.option("--agent", help="Agent ID.")
@global_options
def budget_show(agent: Optional[str]) -> None:
    """Show current budget status and spend."""
    args = {"agent_id": agent} if agent else {}
    invoke_command(click.get_current_context(), "budget.show", args)


@budget.command("reset")
@click.option("--agent", help="Agent ID.")
@global_options
def budget_reset(agent: Optional[str]) -> None:
    """Reset spent budget counter."""
    args = {"agent_id": agent} if agent else {}
    invoke_command(click.get_current_context(), "budget.reset", args)


@click.group()
@global_options
def route() -> None:
    """Manage routing policies, tiers, and fallback chains."""
    pass


@route.command("set")
@click.argument("agent_id")
@click.option("--model", help="Primary model ID.")
@click.option("--tier", type=click.Choice(_ROUTE_TIER_CHOICES), help="Model tier.")
@click.option("--fallbacks", help="Comma-separated fallback model IDs.")
@click.option("--local-only/--no-local-only", "local_only", default=None, help="Enforce local-only routing.")
@global_options
def route_set(
    agent_id: str,
    model: Optional[str],
    tier: Optional[str],
    fallbacks: Optional[str],
    local_only: Optional[bool],
) -> None:
    """Configure routing profile for an agent."""
    fallback_list = [f.strip() for f in fallbacks.split(",")] if fallbacks else None
    payload: dict[str, Any] = {
        "agent_id": agent_id,
        "model": model,
        "tier": tier,
        "fallbacks": fallback_list,
    }
    if local_only is not None:
        payload["local_only"] = local_only
    invoke_command(
        click.get_current_context(),
        "route.set",
        payload,
    )


@route.command("show")
@click.argument("agent_id", required=False)
@global_options
def route_show(agent_id: Optional[str]) -> None:
    """Show routing profile for agent(s)."""
    args = {"agent_id": agent_id} if agent_id else {}
    invoke_command(click.get_current_context(), "route.show", args)
