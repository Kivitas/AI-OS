# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Click CLI command group for AIOS multi-user RBAC (``aios rbac ...``)."""

from __future__ import annotations

from typing import Optional

import click

from aios.cli.common import global_options, invoke_command


@click.group(name="rbac")
@global_options
def rbac_group() -> None:
    """Manage multi-user RBAC principals, roles, bindings, and authorization checks."""
    pass


@rbac_group.group(name="user")
@global_options
def rbac_user_group() -> None:
    """Manage RBAC users."""
    pass


@rbac_user_group.command(name="create")
@click.argument("user_id")
@click.option("--username", default=None, help="Unique username (defaults to user_id).")
@click.option("--tenant", "tenant_id", default="default", show_default=True, help="Tenant identifier.")
@click.option("--display-name", default=None, help="Optional display name.")
@click.option("--role", "roles", multiple=True, help="Initial role to assign (repeatable).")
@global_options
def rbac_user_create(
    user_id: str,
    username: Optional[str],
    tenant_id: str,
    display_name: Optional[str],
    roles: tuple[str, ...],
) -> None:
    """Create a new RBAC user."""
    payload = {
        "user_id": user_id,
        "username": username,
        "tenant_id": tenant_id,
        "display_name": display_name,
        "roles": list(roles),
    }
    invoke_command(click.get_current_context(), "rbac.user.create", payload)


@rbac_user_group.command(name="ls")
@click.option("--tenant", "tenant_id", default=None, help="Filter users by tenant ID.")
@global_options
def rbac_user_ls(tenant_id: Optional[str]) -> None:
    """List RBAC users."""
    payload = {"tenant_id": tenant_id} if tenant_id else {}
    invoke_command(click.get_current_context(), "rbac.user.ls", payload)


@rbac_group.group(name="role")
@global_options
def rbac_role_group() -> None:
    """Manage RBAC roles and assignments."""
    pass


@rbac_role_group.command(name="create")
@click.argument("role_name")
@click.option(
    "--permission",
    "-p",
    "permissions",
    multiple=True,
    required=True,
    help="Permission pattern to grant (repeatable, e.g. 'box.exec' or 'brain.*').",
)
@click.option("--description", default="", help="Role description.")
@click.option("--tenant", "tenant_id", default="*", show_default=True, help="Tenant scope ('*' for global).")
@global_options
def rbac_role_create(
    role_name: str,
    permissions: tuple[str, ...],
    description: str,
    tenant_id: str,
) -> None:
    """Create a custom RBAC role."""
    invoke_command(
        click.get_current_context(),
        "rbac.role.create",
        {
            "role_name": role_name,
            "permissions": list(permissions),
            "description": description,
            "tenant_id": tenant_id,
        },
    )


@rbac_role_group.command(name="assign")
@click.argument("user_id")
@click.argument("role_name")
@click.option("--tenant", "tenant_id", default=None, help="Tenant scope (defaults to user's tenant).")
@global_options
def rbac_role_assign(user_id: str, role_name: str, tenant_id: Optional[str]) -> None:
    """Assign a role to a user."""
    payload = {"user_id": user_id, "role_name": role_name}
    if tenant_id:
        payload["tenant_id"] = tenant_id
    invoke_command(click.get_current_context(), "rbac.role.assign", payload)


@rbac_role_group.command(name="ls")
@click.option("--tenant", "tenant_id", default=None, help="Filter roles visible to tenant.")
@global_options
def rbac_role_ls(tenant_id: Optional[str]) -> None:
    """List RBAC roles."""
    payload = {"tenant_id": tenant_id} if tenant_id else {}
    invoke_command(click.get_current_context(), "rbac.role.ls", payload)


@rbac_group.command(name="check")
@click.argument("user_id")
@click.argument("permission")
@click.option("--tenant", "tenant_id", default=None, help="Tenant context to enforce.")
@click.option("--resource", default=None, help="Optional resource identifier.")
@global_options
def rbac_check(
    user_id: str,
    permission: str,
    tenant_id: Optional[str],
    resource: Optional[str],
) -> None:
    """Check whether a user is authorized for a permission."""
    payload = {"user_id": user_id, "permission": permission}
    if tenant_id:
        payload["tenant_id"] = tenant_id
    if resource:
        payload["resource"] = resource
    invoke_command(click.get_current_context(), "rbac.check", payload)
