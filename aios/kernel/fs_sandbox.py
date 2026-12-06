from __future__ import annotations

import os
from pathlib import Path

from aios.core.errors import PolicyDeniedError


def safe_resolve_within(workspace_dir: Path, target_path: Path) -> Path:
    """Resolve target_path safely within workspace_dir, rejecting symlinks that escape it."""
    ws_input = Path(workspace_dir).expanduser()
    ws_abs = Path(os.path.abspath(str(ws_input)))
    ws_resolved = ws_abs.resolve()

    raw_target = Path(target_path).expanduser()
    if raw_target.is_absolute():
        candidate = Path(os.path.abspath(str(raw_target)))
    else:
        candidate = Path(os.path.abspath(str(ws_resolved / raw_target)))

    # Walk every existing path prefix (including leaf if it exists or is a broken symlink)
    # and reject any symlink whose resolved target escapes workspace_dir.
    cur = Path(candidate.anchor) if candidate.anchor else Path(".")
    for part in candidate.parts[1:] if candidate.anchor else candidate.parts:
        cur = cur / part
        if cur.is_symlink():
            link_resolved = cur.resolve()
            if not link_resolved.is_relative_to(ws_resolved):
                raise PolicyDeniedError(
                    f"Symlink '{cur}' escapes workspace '{ws_resolved}'",
                    details={
                        "symlink": str(cur),
                        "resolved": str(link_resolved),
                        "workspace_dir": str(ws_resolved),
                    },
                )

    resolved = candidate.resolve()
    if not resolved.is_relative_to(ws_resolved):
        raise PolicyDeniedError(
            f"Path '{resolved}' is outside workspace '{ws_resolved}'",
            details={
                "path": str(resolved),
                "workspace_dir": str(ws_resolved),
            },
        )
    return resolved
