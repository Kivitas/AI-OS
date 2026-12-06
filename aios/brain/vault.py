# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Markdown vault storage with strict path confinement and external Obsidian vault support."""

from __future__ import annotations

import os
import re
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

from aios.brain.parser import content_hash, slugify
from aios.core.errors import NotFoundError, PolicyDeniedError, UsageError
from aios.kernel.fs_sandbox import safe_resolve_within

_SPACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_IGNORED_DIRS = frozenset({".aios", ".obsidian", ".git", ".trash", "__pycache__"})
_MAX_NOTE_BYTES = 4 * 1024 * 1024  # 4 MiB safety cap per Markdown note


@dataclass(frozen=True)
class VaultFile:
    """Metadata for a Markdown file discovered inside the vault."""

    rel_path: str
    abs_path: Path
    space: str
    mtime: float


def validate_space(space: str) -> str:
    """Validate a Brain space identifier (e.g. ``shared``, ``agent-a``, ``project-x``, ``daily``, ``obsidian``)."""
    cleaned = (space or "").strip()
    if (
        not cleaned
        or not _SPACE_RE.match(cleaned)
        or ".." in cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or cleaned in (".", "..")
    ):
        raise UsageError(
            "Invalid brain space name. Must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ without path separators.",
            details={"space": space},
        )
    return cleaned


def _atomic_write_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_fd, tmp_name = tempfile.mkstemp(
        prefix=f".{path.name}.",
        suffix=".tmp",
        dir=str(path.parent),
    )
    try:
        with os.fdopen(tmp_fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, path)
    except BaseException:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


class BrainVault:
    """Manages Markdown notes under ``<home_dir>/brain/`` and optional external Obsidian vaults."""

    def __init__(
        self,
        home_dir: Path | str,
        vault_root: Optional[Path | str] = None,
        external_vault_path: Optional[Path | str] = None,
        external_mode: str = "mirror",
    ) -> None:
        self.home_dir = Path(home_dir).expanduser().resolve()
        self.local_root = (
            Path(vault_root).expanduser().resolve()
            if vault_root is not None
            else (self.home_dir / "brain").resolve()
        )
        self.external_vault_path: Optional[Path] = None
        self.external_mode: str = "mirror"

        self.ensure_layout()

        if external_vault_path is not None:
            self.set_external_vault(external_vault_path, mode=external_mode)

    @property
    def active_root(self) -> Path:
        """Primary root used for reads/writes (external vault when in ``primary`` mode)."""
        if self.external_vault_path is not None and self.external_mode == "primary":
            return self.external_vault_path
        return self.local_root

    def ensure_layout(self) -> None:
        """Ensure standard Brain vault subdirectories exist under ``local_root``."""
        (self.local_root / "spaces" / "shared").mkdir(parents=True, exist_ok=True)
        (self.local_root / "daily").mkdir(parents=True, exist_ok=True)
        (self.local_root / ".aios").mkdir(parents=True, exist_ok=True)

    def set_external_vault(
        self,
        vault_path: Path | str,
        mode: str = "mirror",
    ) -> Path:
        """Configure an external Obsidian vault directory in ``primary`` or ``mirror`` mode."""
        mode_norm = (mode or "mirror").strip().lower()
        if mode_norm not in ("primary", "mirror"):
            raise UsageError(
                "Obsidian vault mode must be 'primary' or 'mirror'.",
                details={"mode": mode},
            )
        ext_path = Path(vault_path).expanduser().resolve()
        for protected in (self.home_dir, self.local_root):
            protected_resolved = protected.resolve()
            if (
                ext_path == protected_resolved
                or ext_path.is_relative_to(protected_resolved)
                or protected_resolved.is_relative_to(ext_path)
            ):
                raise PolicyDeniedError(
                    "External Obsidian vault path cannot equal, be inside, or be an ancestor of AIOS home or local brain vault.",
                    details={"vault_path": str(ext_path)},
                )
        if not ext_path.exists():
            raise NotFoundError(
                f"External Obsidian vault directory does not exist: {ext_path}",
                details={"vault_path": str(ext_path)},
            )
        if not ext_path.is_dir():
            raise UsageError(
                f"External Obsidian vault path is not a directory: {ext_path}",
                details={"vault_path": str(ext_path)},
            )
        self.external_vault_path = ext_path
        self.external_mode = mode_norm
        if mode_norm == "mirror":
            (self.local_root / "spaces" / "obsidian").mkdir(parents=True, exist_ok=True)
        return ext_path

    def clear_external_vault(self) -> None:
        """Disconnect external Obsidian vault and revert to local vault root."""
        self.external_vault_path = None
        self.external_mode = "mirror"

    def space_dir(self, space: str) -> Path:
        """Return the confined directory path for a given space, creating it if needed."""
        sp = validate_space(space)
        root = self.active_root
        if sp == "daily":
            rel = Path("daily")
        else:
            rel = Path("spaces") / sp
        resolved = safe_resolve_within(root, rel)
        resolved.mkdir(parents=True, exist_ok=True)
        return resolved

    def _sanitize_note_relpath(self, slug_or_relpath: str) -> Path:
        raw = (slug_or_relpath or "").strip()
        if not raw:
            raise UsageError("Note slug or relative path must be non-empty.")
        if raw.startswith(("/", "\\")) or "\x00" in raw:
            raise PolicyDeniedError(
                "Absolute or null-byte note paths are not allowed.",
                details={"path": slug_or_relpath},
            )
        parts = [p for p in raw.replace("\\", "/").split("/") if p]
        if not parts or any(p in (".", "..") for p in parts):
            raise PolicyDeniedError(
                f"Path traversal is not allowed in note path: {slug_or_relpath}",
                details={"path": slug_or_relpath},
            )
        if not parts[-1].lower().endswith(".md"):
            parts[-1] = f"{slugify(parts[-1])}.md"
        return Path(*parts)

    def note_path(self, space: str, slug_or_relpath: str) -> Path:
        """Resolve a note's absolute path strictly confined within the space and active vault root."""
        sp_dir = self.space_dir(space)
        rel_note = self._sanitize_note_relpath(slug_or_relpath)
        resolved = safe_resolve_within(sp_dir, rel_note)
        # Double-check confinement against the overall active vault root as well.
        safe_resolve_within(self.active_root, resolved)
        return resolved

    def daily_note_path(self, date_str: Optional[str] = None) -> Path:
        """Return the confined path for ``daily/YYYY-MM-DD.md``."""
        if date_str is None:
            day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        else:
            day = date_str.strip()
            if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
                raise UsageError(
                    "Daily note date must be in YYYY-MM-DD format.",
                    details={"date": date_str},
                )
        return self.note_path("daily", f"{day}.md")

    def resolve_existing_note(self, path_or_rel: str | Path) -> Path:
        """Resolve an existing note path strictly confined within active_root (or external_vault_path)."""
        candidate = Path(path_or_rel)
        try:
            resolved = safe_resolve_within(self.active_root, candidate)
            if resolved.is_file():
                return resolved
        except PolicyDeniedError:
            if self.external_vault_path is not None:
                resolved = safe_resolve_within(self.external_vault_path, candidate)
                if resolved.is_file():
                    return resolved
            raise
        raise NotFoundError(
            f"Note file not found: {path_or_rel}",
            details={"path": str(path_or_rel)},
        )

    def write_note(self, space: str, slug_or_relpath: str, content: str) -> Path:
        """Atomically write a Markdown note inside the specified space."""
        target = self.note_path(space, slug_or_relpath)
        if len(content.encode("utf-8")) > _MAX_NOTE_BYTES:
            raise UsageError(
                f"Note content exceeds maximum allowed size ({_MAX_NOTE_BYTES} bytes)."
            )
        _atomic_write_text(target, content)
        return target

    def write_path(self, target_path: str | Path, content: str) -> Path:
        """Atomically overwrite an existing note path confined within active_root."""
        resolved = safe_resolve_within(self.active_root, Path(target_path))
        if len(content.encode("utf-8")) > _MAX_NOTE_BYTES:
            raise UsageError(
                f"Note content exceeds maximum allowed size ({_MAX_NOTE_BYTES} bytes)."
            )
        _atomic_write_text(resolved, content)
        return resolved

    def read_note(self, path_or_rel: str | Path) -> str:
        """Read a Markdown note strictly confined within the vault."""
        resolved = self.resolve_existing_note(path_or_rel)
        return resolved.read_text(encoding="utf-8")

    def _infer_space_from_rel(self, rel_posix: str) -> str:
        parts = rel_posix.split("/")
        if len(parts) >= 3 and parts[0] == "spaces":
            return parts[1]
        if len(parts) >= 2 and parts[0] == "daily":
            return "daily"
        # Notes at root or arbitrary folders of an external primary Obsidian vault default to 'shared'
        return "shared"

    def list_markdown_files(self, space: Optional[str] = None) -> list[VaultFile]:
        """Walk the active vault root safely and return all Markdown files."""
        root = self.active_root
        if not root.exists():
            return []

        if space is not None:
            sp = validate_space(space)
            scan_root = self.space_dir(sp)
            if not scan_root.exists():
                return []
        else:
            sp = None
            scan_root = root

        resolved_root = root.resolve()
        results: list[VaultFile] = []

        for dirpath, dirnames, filenames in os.walk(scan_root, topdown=True, followlinks=False):
            cur_dir = Path(dirpath)
            kept_dirs: list[str] = []
            for d in sorted(dirnames):
                if d in _IGNORED_DIRS or d.startswith("."):
                    continue
                dpath = cur_dir / d
                if dpath.is_symlink():
                    try:
                        if not dpath.resolve().is_relative_to(resolved_root):
                            continue
                    except OSError:
                        continue
                kept_dirs.append(d)
            dirnames[:] = kept_dirs

            for fname in sorted(filenames):
                if not fname.lower().endswith(".md") or fname.startswith("."):
                    continue
                fpath = cur_dir / fname
                try:
                    resolved_f = safe_resolve_within(resolved_root, fpath)
                except PolicyDeniedError:
                    continue
                if not resolved_f.is_file():
                    continue
                try:
                    st = resolved_f.stat()
                except OSError:
                    continue
                if st.st_size > _MAX_NOTE_BYTES:
                    continue
                rel_posix = resolved_f.relative_to(resolved_root).as_posix()
                inferred_space = sp if sp is not None else self._infer_space_from_rel(rel_posix)
                results.append(
                    VaultFile(
                        rel_path=rel_posix,
                        abs_path=resolved_f,
                        space=inferred_space,
                        mtime=st.st_mtime,
                    )
                )

        return results

    def _scan_dir_markdown(self, base_dir: Path) -> dict[str, tuple[Path, float]]:
        resolved_base = base_dir.resolve()
        found: dict[str, tuple[Path, float]] = {}
        if not resolved_base.is_dir():
            return found
        for dirpath, dirnames, filenames in os.walk(resolved_base, topdown=True, followlinks=False):
            cur = Path(dirpath)
            dirnames[:] = [
                d
                for d in sorted(dirnames)
                if d not in _IGNORED_DIRS and not d.startswith(".") and not (cur / d).is_symlink()
            ]
            for fname in sorted(filenames):
                if not fname.lower().endswith(".md") or fname.startswith("."):
                    continue
                fpath = cur / fname
                try:
                    resolved_f = safe_resolve_within(resolved_base, fpath)
                except PolicyDeniedError:
                    continue
                if not resolved_f.is_file():
                    continue
                try:
                    st = resolved_f.stat()
                except OSError:
                    continue
                if st.st_size > _MAX_NOTE_BYTES:
                    continue
                rel = resolved_f.relative_to(resolved_base).as_posix()
                found[rel] = (resolved_f, st.st_mtime)
        return found

    def sync_external_vault(self, direction: str = "bidirectional") -> dict[str, Any]:
        """Synchronize Markdown notes with the configured external Obsidian vault.

        - In ``primary`` mode, AIOS reads/writes the external vault directly; returns file counts.
        - In ``mirror`` mode, synchronizes ``.md`` notes between ``external_vault_path`` and
          ``<local_root>/spaces/obsidian/`` using content hashes and mtimes.
        """
        if self.external_vault_path is None:
            raise UsageError("No external Obsidian vault is connected.")

        dir_norm = (direction or "bidirectional").strip().lower()
        if dir_norm not in ("bidirectional", "pull", "push"):
            raise UsageError(
                "Sync direction must be 'bidirectional', 'pull', or 'push'.",
                details={"direction": direction},
            )

        if self.external_mode == "primary":
            files = self.list_markdown_files()
            return {
                "mode": "primary",
                "vault_path": str(self.external_vault_path),
                "direction": dir_norm,
                "pulled": 0,
                "pushed": 0,
                "unchanged": len(files),
                "total_notes": len(files),
            }

        mirror_dir = self.space_dir("obsidian")
        ext_files = self._scan_dir_markdown(self.external_vault_path)
        loc_files = self._scan_dir_markdown(mirror_dir)

        pulled = 0
        pushed = 0
        unchanged = 0
        all_rels = sorted(set(ext_files.keys()) | set(loc_files.keys()))

        for rel in all_rels:
            ext_entry = ext_files.get(rel)
            loc_entry = loc_files.get(rel)

            if ext_entry is not None and loc_entry is None:
                if dir_norm in ("bidirectional", "pull"):
                    dst = safe_resolve_within(mirror_dir, Path(rel))
                    _atomic_write_text(dst, ext_entry[0].read_text(encoding="utf-8"))
                    pulled += 1
            elif loc_entry is not None and ext_entry is None:
                if dir_norm in ("bidirectional", "push"):
                    dst = safe_resolve_within(self.external_vault_path, Path(rel))
                    _atomic_write_text(dst, loc_entry[0].read_text(encoding="utf-8"))
                    pushed += 1
            elif ext_entry is not None and loc_entry is not None:
                ext_text = ext_entry[0].read_text(encoding="utf-8")
                loc_text = loc_entry[0].read_text(encoding="utf-8")
                if content_hash(ext_text) == content_hash(loc_text):
                    unchanged += 1
                    continue
                if dir_norm == "pull" or (dir_norm == "bidirectional" and ext_entry[1] >= loc_entry[1]):
                    _atomic_write_text(loc_entry[0], ext_text)
                    pulled += 1
                elif dir_norm in ("push", "bidirectional"):
                    _atomic_write_text(ext_entry[0], loc_text)
                    pushed += 1

        return {
            "mode": "mirror",
            "vault_path": str(self.external_vault_path),
            "mirror_dir": str(mirror_dir),
            "direction": dir_norm,
            "pulled": pulled,
            "pushed": pushed,
            "unchanged": unchanged,
            "total_notes": len(all_rels),
        }
