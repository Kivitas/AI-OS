# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

from __future__ import annotations

from aios.apps.catalog import CURATED_APPS, get_catalog_app, list_catalog_apps
from aios.apps.manager import (
    AppInspectArgs,
    AppInstallArgs,
    AppListArgs,
    AppManager,
    AppRunArgs,
    AppUninstallArgs,
    register_app_commands,
)
from aios.apps.manifest import (
    AppCommandSpec,
    AppManifest,
    VALID_INSTALLERS,
    load_manifest_file,
    parse_manifest,
    parse_simple_yaml,
    validate_app_name,
    validate_command_name,
    validate_package_name,
)

from aios.apps.signing import (
    REQUIRE_SIGNED_ENV_VAR,
    SIGNATURE_ALGORITHM,
    add_trusted_key,
    canonical_manifest_bytes,
    compute_key_id,
    generate_signing_keypair,
    load_trusted_keys,
    remove_trusted_key,
    require_signed_apps_env,
    sign_manifest,
    trusted_keys_path,
    verify_manifest_signature,
)

__all__ = [
    "AppCommandSpec",
    "AppInspectArgs",
    "AppInstallArgs",
    "AppListArgs",
    "AppManager",
    "AppManifest",
    "AppRunArgs",
    "AppUninstallArgs",
    "CURATED_APPS",
    "REQUIRE_SIGNED_ENV_VAR",
    "SIGNATURE_ALGORITHM",
    "VALID_INSTALLERS",
    "add_trusted_key",
    "canonical_manifest_bytes",
    "compute_key_id",
    "generate_signing_keypair",
    "get_catalog_app",
    "list_catalog_apps",
    "load_manifest_file",
    "load_trusted_keys",
    "parse_manifest",
    "parse_simple_yaml",
    "register_app_commands",
    "remove_trusted_key",
    "require_signed_apps_env",
    "sign_manifest",
    "trusted_keys_path",
    "validate_app_name",
    "validate_command_name",
    "validate_package_name",
    "verify_manifest_signature",
]
