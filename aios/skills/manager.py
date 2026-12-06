"""AIOS Skills Hub: install, manage, search, render, and export reusable SKILL.md packages."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlparse

from pydantic import BaseModel, Field

from aios.core.config import AIOSConfig
from aios.core.errors import ConflictError, NotFoundError, PolicyDeniedError, UsageError
from aios.core.models import utc_now_iso
from aios.kernel.fs_sandbox import safe_resolve_within
from aios.kernel.network_guard import validate_url_and_resolve
from aios.kernel.policy import PolicyEngine
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.skills.parser import ParsedSkill, parse_skill_dir
from aios.store.sqlite_store import SQLiteStore

SKILL_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
_TOKEN_RE = re.compile(r"[a-z0-9]+")

MAX_SKILLS = 128
MAX_SKILL_FILES = 200
MAX_SKILL_FILE_BYTES = 512 * 1024
MAX_SKILL_TOTAL_BYTES = 5 * 1024 * 1024
MAX_RENDER_CHARS = 64 * 1024
GIT_CLONE_TIMEOUT_S = 60.0

_DISALLOWED_GIT_PREFIXES = ("file://", "ext::", "git::", "ftp://", "ftps://", "ssh://", "git://")


def validate_skill_name(name: str) -> str:
    """Validate skill name against strict regex and path-traversal rules."""
    cleaned = (name or "").strip()
    if (
        not cleaned
        or not SKILL_NAME_RE.match(cleaned)
        or ".." in cleaned
        or "/" in cleaned
        or "\\" in cleaned
        or cleaned in (".", "..")
    ):
        raise UsageError(
            "Invalid skill name. Must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ without '..' or path separators.",
            details={"name": name},
        )
    return cleaned


def _is_git_url(source: str) -> bool:
    low = source.lower()
    if low.startswith(_DISALLOWED_GIT_PREFIXES) or low.startswith(("https://", "http://")):
        return True
    if "://" in source or low.startswith("git@"):
        return True
    return False


def _validate_git_url(source: str) -> str:
    s = source.strip()
    low = s.lower()
    if not s or "\x00" in s or s.startswith("-"):
        raise UsageError("Invalid git skill source URL.", details={"source": source})
    if low.startswith("file://") or low.startswith("ext::") or "::" in s.split("/", 1)[0]:
        raise UsageError(
            "Disallowed git URL scheme (file:// and ext:: are forbidden).",
            details={"source": source},
        )
    if low.startswith("git@"):
        raise UsageError(
            "SSH git URLs are not permitted; use an https:// repository URL.",
            details={"source": source},
        )
    parsed = urlparse(s)
    if parsed.scheme.lower() not in ("https", "http") or not parsed.hostname:
        raise UsageError(
            "Git skill source must be a valid https:// or http:// URL.",
            details={"source": source},
        )
    if parsed.username or parsed.password:
        raise UsageError("Credentials embedded in git URL are not allowed.")
    return s


def _collect_safe_files(root: Path) -> list[tuple[str, Path, int]]:
    """Walk ``root`` safely, rejecting any symlinks or size/file-count limit violations."""
    resolved_root = root.resolve()
    files: list[tuple[str, Path, int]] = []
    total_bytes = 0

    for dirpath, dirnames, filenames in os.walk(root, topdown=True, followlinks=False):
        cur_dir = Path(dirpath)
        # Skip VCS metadata directory if present
        kept_dirs: list[str] = []
        for d in sorted(dirnames):
            if d == ".git":
                continue
            dpath = cur_dir / d
            if dpath.is_symlink():
                raise UsageError(
                    f"Symlink detected in skill directory (symlinks are not allowed): {dpath.name}",
                    details={"entry": d},
                )
            try:
                dpath.resolve().relative_to(resolved_root)
            except ValueError as exc:
                raise UsageError(
                    f"Path escape detected in skill directory: {dpath.name}",
                    details={"entry": d},
                ) from exc
            kept_dirs.append(d)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = cur_dir / fname
            if fpath.is_symlink():
                raise UsageError(
                    f"Symlink detected in skill directory (symlinks are not allowed): {fname}",
                    details={"entry": fname},
                )
            try:
                resolved_f = fpath.resolve()
                resolved_f.relative_to(resolved_root)
            except ValueError as exc:
                raise UsageError(
                    f"Path escape detected in skill directory: {fname}",
                    details={"entry": fname},
                ) from exc
            if not fpath.is_file():
                continue
            fsize = fpath.stat().st_size
            if fsize > MAX_SKILL_FILE_BYTES:
                raise UsageError(
                    f"Skill file '{fname}' exceeds maximum file size ({MAX_SKILL_FILE_BYTES} bytes).",
                    details={"file": fname, "size": fsize},
                )
            total_bytes += fsize
            if total_bytes > MAX_SKILL_TOTAL_BYTES:
                raise UsageError(
                    f"Skill exceeds maximum total size ({MAX_SKILL_TOTAL_BYTES} bytes).",
                    details={"total_bytes": total_bytes},
                )
            rel = fpath.relative_to(root).as_posix()
            files.append((rel, fpath, fsize))
            if len(files) > MAX_SKILL_FILES:
                raise UsageError(
                    f"Skill exceeds maximum file count ({MAX_SKILL_FILES}).",
                    details={"file_count": len(files)},
                )
    return files


def _hash_files(files: list[tuple[str, Path, int]]) -> str:
    h = hashlib.sha256()
    for rel, fpath, _ in sorted(files, key=lambda item: item[0]):
        h.update(rel.encode("utf-8"))
        h.update(b"\x00")
        h.update(fpath.read_bytes())
        h.update(b"\x00")
    return h.hexdigest()


class SkillManager:
    """Manages installed SKILL.md packages backed by local storage and SQLite metadata."""

    def __init__(
        self,
        config: AIOSConfig,
        store: SQLiteStore,
        bus: Any = None,
        policy: Any = None,
    ) -> None:
        self.config = config
        self.store = store
        self.bus = bus
        self.policy = policy
        self.skills_dir = (config.home_dir / "skills").resolve()
        self.skills_dir.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()

    def _resolve_policy(self, policy: Any = None) -> Any:
        if policy is not None:
            return policy
        if self.policy is not None:
            return self.policy
        return PolicyEngine(self.store)

    def _emit(self, topic: str, agent_id: str, payload: dict[str, Any]) -> None:
        bus = self.bus
        if bus is None:
            return
        pub = getattr(bus, "publish", None)
        if callable(pub):
            try:
                pub(topic=topic, agent_id=agent_id, payload=payload)
            except Exception:
                pass

    def _row(self, name: str) -> Any:
        row = self.store.fetchone("SELECT * FROM skills WHERE name = ?", (name,))
        if row is None:
            raise NotFoundError(f"Skill '{name}' not found.", details={"name": name})
        return row

    @staticmethod
    def _assert_owner(row: Any, caller: str) -> None:
        if caller == "root":
            return
        if str(row["installed_by"]) != caller:
            raise PolicyDeniedError(
                f"Agent '{caller}' cannot manage skill '{row['name']}' owned by another agent.",
                details={"agent_id": caller, "name": str(row["name"])},
            )

    @staticmethod
    def _row_to_dict(row: Any) -> dict[str, Any]:
        try:
            tags = json.loads(row["tags_json"] or "[]")
        except ValueError:
            tags = []
        if not isinstance(tags, list):
            tags = []
        return {
            "name": str(row["name"]),
            "description": str(row["description"]),
            "version": row["version"],
            "source": row["source"],
            "path": str(row["path"]),
            "tags": [str(t) for t in tags],
            "enabled": bool(row["enabled"]),
            "installed_by": str(row["installed_by"]),
            "content_hash": str(row["content_hash"]),
            "created_at": str(row["created_at"]),
            "updated_at": str(row["updated_at"]),
        }

    def _clone_git_source(self, url: str, dest: Path) -> None:
        git_bin = shutil.which("git")
        if not git_bin:
            raise UsageError("git executable not found on PATH; cannot install skill from git URL.")
        env = {
            "PATH": os.environ.get("PATH", os.defpath),
            "HOME": str(dest.parent),
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_TERMINAL_PROMPT": "0",
            "GIT_ALLOW_PROTOCOL": "https",
            "GIT_ASKPASS": "",
        }
        try:
            proc = subprocess.run(
                [
                    git_bin,
                    "-c",
                    "core.hooksPath=/dev/null",
                    "-c",
                    "protocol.ext.allow=never",
                    "-c",
                    "protocol.file.allow=never",
                    "clone",
                    "--depth",
                    "1",
                    "--single-branch",
                    "--no-recurse-submodules",
                    "--",
                    url,
                    str(dest),
                ],
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                timeout=GIT_CLONE_TIMEOUT_S,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            raise UsageError(
                f"git clone timed out after {GIT_CLONE_TIMEOUT_S}s.",
                details={"source": url},
            ) from exc
        except OSError as exc:
            raise UsageError(f"Failed to invoke git: {exc}", details={"source": url}) from exc
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()[:400]
            raise UsageError(
                f"git clone failed (exit {proc.returncode}): {err}",
                details={"source": url, "returncode": proc.returncode},
            )
        git_dir = dest / ".git"
        if git_dir.exists():
            shutil.rmtree(git_dir, ignore_errors=True)

    def install(
        self,
        source: str,
        installed_by: str = "root",
        policy: Any = None,
    ) -> dict[str, Any]:
        """Install a skill from a local directory or a safe https git URL."""
        raw_source = (source or "").strip()
        if not raw_source or "\x00" in raw_source:
            raise UsageError("Skill source must be a non-empty directory path or git URL.")

        caller = (installed_by or "root").strip() or "root"
        eff_policy = self._resolve_policy(policy)

        with tempfile.TemporaryDirectory(prefix="aios_skill_src_") as tmp_dir_str:
            tmp_dir = Path(tmp_dir_str)
            if _is_git_url(raw_source):
                clean_url = _validate_git_url(raw_source)
                validate_url_and_resolve(
                    eff_policy,
                    caller,
                    clean_url,
                    allowed_schemes=("https",),
                )
                src_dir = tmp_dir / "repo"
                self._clone_git_source(clean_url, src_dir)
                recorded_source = clean_url
            else:
                if raw_source.startswith("-"):
                    raise UsageError("Invalid skill source path.", details={"source": raw_source})
                checked_path = eff_policy.check_path(caller, raw_source)
                if caller != "root":
                    agent_policy = eff_policy.get_policy(caller)
                    if not agent_policy.workspace_dir:
                        if ".." in caller or "/" in caller or "\\" in caller:
                            raise PolicyDeniedError(
                                f"Agent '{caller}' cannot be mapped to a workspace directory.",
                                details={"agent_id": caller},
                            )
                        default_ws = (self.config.home_dir / "workspaces" / caller).resolve()
                        checked_path = safe_resolve_within(default_ws, Path(raw_source).expanduser())
                candidate = checked_path
                if not candidate.exists():
                    raise NotFoundError(
                        f"Skill source path does not exist: {raw_source}",
                        details={"source": raw_source},
                    )
                if not candidate.is_dir():
                    raise UsageError(
                        f"Skill source must be a directory containing SKILL.md: {raw_source}",
                        details={"source": raw_source},
                    )
                src_dir = candidate.resolve()
                recorded_source = str(src_dir)

            # Validate files & reject symlinks / oversized packages BEFORE parsing/copying
            safe_files = _collect_safe_files(src_dir)
            parsed: ParsedSkill = parse_skill_dir(src_dir, fallback_name=src_dir.name)
            skill_name = validate_skill_name(parsed.name)

            target_dir = (self.skills_dir / skill_name).resolve()
            if target_dir.parent != self.skills_dir:
                raise UsageError(
                    "Invalid skill target path (path traversal rejected).",
                    details={"name": skill_name},
                )

            content_hash = _hash_files(safe_files)

            with self._lock:
                existing = self.store.fetchone("SELECT * FROM skills WHERE name = ?", (skill_name,))
                if existing is not None:
                    self._assert_owner(existing, caller)
                else:
                    count_row = self.store.fetchone("SELECT COUNT(*) FROM skills")
                    if count_row is not None and int(count_row[0]) >= MAX_SKILLS:
                        raise ConflictError(f"Maximum of {MAX_SKILLS} installed skills reached.")

                # Copy into staging dir inside skills_dir, then swap atomically
                self.skills_dir.mkdir(parents=True, exist_ok=True)
                staging_dir = Path(tempfile.mkdtemp(prefix=f".staging_{skill_name}_", dir=self.skills_dir))
                try:
                    for rel, fpath, _ in safe_files:
                        dst = staging_dir / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copyfile(fpath, dst, follow_symlinks=False)
                    if target_dir.exists():
                        shutil.rmtree(target_dir)
                    os.replace(staging_dir, target_dir)
                except BaseException:
                    shutil.rmtree(staging_dir, ignore_errors=True)
                    raise

                now = utc_now_iso()
                with self.store.transaction(immediate=True) as conn:
                    if existing is not None:
                        conn.execute(
                            """
                            UPDATE skills
                            SET description = ?, version = ?, source = ?, path = ?,
                                tags_json = ?, content_hash = ?, updated_at = ?
                            WHERE name = ?
                            """,
                            (
                                parsed.description,
                                parsed.version,
                                recorded_source,
                                str(target_dir),
                                json.dumps(parsed.tags),
                                content_hash,
                                now,
                                skill_name,
                            ),
                        )
                    else:
                        conn.execute(
                            """
                            INSERT INTO skills (
                                name, description, version, source, path,
                                tags_json, enabled, installed_by, content_hash,
                                created_at, updated_at
                            ) VALUES (?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                            """,
                            (
                                skill_name,
                                parsed.description,
                                parsed.version,
                                recorded_source,
                                str(target_dir),
                                json.dumps(parsed.tags),
                                caller,
                                content_hash,
                                now,
                                now,
                            ),
                        )

        self._emit("skill.installed", caller, {"name": skill_name, "version": parsed.version})
        return self.show_skill(skill_name, caller=caller)

    def list_skills(
        self,
        agent_id: Optional[str] = None,
        enabled_only: bool = False,
    ) -> list[dict[str, Any]]:
        """List installed skills. Non-root callers only see skills they installed."""
        clauses: list[str] = []
        params: list[Any] = []
        if agent_id and agent_id != "root":
            clauses.append("installed_by = ?")
            params.append(agent_id)
        if enabled_only:
            clauses.append("enabled = 1")
        where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
        rows = self.store.fetchall(
            f"SELECT * FROM skills {where_sql} ORDER BY name ASC",
            tuple(params),
        )
        return [self._row_to_dict(r) for r in rows]

    def show_skill(self, name: str, caller: str = "root") -> dict[str, Any]:
        row = self._row(name)
        self._assert_owner(row, caller)
        info = self._row_to_dict(row)
        skill_path = Path(info["path"])
        if skill_path.is_dir():
            try:
                parsed = parse_skill_dir(skill_path, fallback_name=info["name"])
                info["instructions"] = parsed.body
                info["requires"] = parsed.requires
                info["scripts"] = parsed.scripts
                info["references"] = parsed.references
            except Exception:
                info["instructions"] = ""
                info["requires"] = []
                info["scripts"] = []
                info["references"] = []
        else:
            info["instructions"] = ""
            info["requires"] = []
            info["scripts"] = []
            info["references"] = []
        return info

    def enable_skill(self, name: str, caller: str = "root") -> dict[str, Any]:
        row = self._row(name)
        self._assert_owner(row, caller)
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE skills SET enabled = 1, updated_at = ? WHERE name = ?",
                (utc_now_iso(), name),
            )
        self._emit("skill.enabled", caller, {"name": name})
        return self._row_to_dict(self._row(name))

    def disable_skill(self, name: str, caller: str = "root") -> dict[str, Any]:
        row = self._row(name)
        self._assert_owner(row, caller)
        with self.store.transaction(immediate=True) as conn:
            conn.execute(
                "UPDATE skills SET enabled = 0, updated_at = ? WHERE name = ?",
                (utc_now_iso(), name),
            )
        self._emit("skill.disabled", caller, {"name": name})
        return self._row_to_dict(self._row(name))

    def remove_skill(self, name: str, caller: str = "root") -> dict[str, Any]:
        row = self._row(name)
        self._assert_owner(row, caller)
        skill_path = Path(str(row["path"])).resolve()
        with self._lock:
            with self.store.transaction(immediate=True) as conn:
                conn.execute("DELETE FROM skills WHERE name = ?", (name,))
            try:
                skill_path.relative_to(self.skills_dir)
                if skill_path.exists():
                    shutil.rmtree(skill_path, ignore_errors=True)
            except ValueError:
                pass
        self._emit("skill.removed", caller, {"name": name})
        return {"removed": True, "name": name}

    def search_skills(
        self,
        query: str,
        agent_id: Optional[str] = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Keyword-scored search across skill name, tags, description, and body."""
        q_raw = (query or "").strip().lower()
        if not q_raw:
            return []
        terms = _TOKEN_RE.findall(q_raw)
        if not terms:
            terms = [q_raw]

        candidates = self.list_skills(agent_id=agent_id, enabled_only=False)
        scored: list[tuple[float, dict[str, Any]]] = []
        for item in candidates:
            name_low = item["name"].lower()
            desc_low = item["description"].lower()
            tags_low = [t.lower() for t in item["tags"]]
            body_low = ""
            skill_path = Path(item["path"])
            if skill_path.is_dir():
                try:
                    parsed = parse_skill_dir(skill_path, fallback_name=item["name"])
                    body_low = parsed.body.lower()
                except Exception:
                    body_low = ""

            score = 0.0
            if q_raw == name_low:
                score += 12.0
            elif q_raw in name_low:
                score += 6.0
            if q_raw in desc_low:
                score += 3.0

            for term in terms:
                if term == name_low:
                    score += 6.0
                elif term in name_low:
                    score += 3.5
                if any(term == tg for tg in tags_low):
                    score += 4.5
                elif any(term in tg for tg in tags_low):
                    score += 2.5
                if term in desc_low:
                    score += 2.0
                if term in body_low:
                    score += 1.0

            if score > 0.0:
                enriched = dict(item)
                enriched["score"] = round(score, 2)
                scored.append((score, enriched))

        scored.sort(key=lambda pair: (-pair[0], pair[1]["name"]))
        lim = max(1, min(int(limit or 20), 200))
        return [entry for _, entry in scored[:lim]]

    def render_for_agent(self, agent_id: str, names: list[str]) -> str:
        """Render combined prompt instructions for the requested enabled skills."""
        if not names:
            return ""
        caller = (agent_id or "root").strip() or "root"
        blocks: list[str] = []
        seen: set[str] = set()
        total_chars = 0

        for raw_name in names:
            name = (raw_name or "").strip()
            if not name or name in seen:
                continue
            seen.add(name)
            row = self._row(name)
            owner = str(row["installed_by"])
            if caller != "root" and owner not in (caller, "root"):
                raise PolicyDeniedError(
                    f"Agent '{caller}' cannot use skill '{name}' owned by another agent.",
                    details={"agent_id": caller, "name": name},
                )
            if not bool(row["enabled"]):
                raise UsageError(f"Skill '{name}' is disabled.", details={"name": name})
            skill_path = Path(str(row["path"]))
            parsed = parse_skill_dir(skill_path, fallback_name=name)
            header = f"## Skill: {parsed.name}"
            if parsed.version:
                header += f" (v{parsed.version})"
            parts = [header, parsed.description]
            if parsed.body:
                parts.append(parsed.body)
            block = "\n\n".join(p for p in parts if p).strip()
            if total_chars + len(block) > MAX_RENDER_CHARS:
                remaining = max(0, MAX_RENDER_CHARS - total_chars)
                if remaining > 64:
                    blocks.append(block[:remaining] + "\n...[truncated]")
                break
            blocks.append(block)
            total_chars += len(block)

        if not blocks:
            return ""
        return "# Active Skills\n\n" + "\n\n---\n\n".join(blocks)

    def export_to(
        self,
        harness_config_dir: Path | str,
        names: Optional[list[str]] = None,
        agent_id: str = "root",
    ) -> dict[str, Any]:
        """Export enabled skills into ``<harness_config_dir>/skills/<name>/``."""
        base_dir = Path(harness_config_dir).expanduser().resolve()
        dest_root = (base_dir / "skills").resolve()
        dest_root.mkdir(parents=True, exist_ok=True)

        if names is not None:
            selected = [self._row_to_dict(self._row(n)) for n in names]
            if agent_id != "root":
                for s in selected:
                    if s["installed_by"] not in (agent_id, "root"):
                        raise PolicyDeniedError(
                            f"Agent '{agent_id}' cannot export skill '{s['name']}'.",
                            details={"agent_id": agent_id, "name": s["name"]},
                        )
        else:
            selected = self.list_skills(agent_id=agent_id, enabled_only=True)

        exported: list[str] = []
        for item in selected:
            if not item["enabled"]:
                continue
            skill_name = validate_skill_name(item["name"])
            src_dir = Path(item["path"]).resolve()
            if not src_dir.is_dir():
                continue
            safe_files = _collect_safe_files(src_dir)
            out_dir = (dest_root / skill_name).resolve()
            if out_dir.parent != dest_root:
                continue
            if out_dir.exists():
                shutil.rmtree(out_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            for rel, fpath, _ in safe_files:
                dst = out_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(fpath, dst, follow_symlinks=False)
            exported.append(skill_name)

        return {
            "target_dir": str(dest_root),
            "exported": exported,
            "count": len(exported),
        }


# ---------------------------------------------------------------------------
# Kernel commands
# ---------------------------------------------------------------------------


class SkillInstallArgs(BaseModel):
    source: str


class SkillListArgs(BaseModel):
    enabled_only: bool = False


class SkillNameArgs(BaseModel):
    name: str


class SkillSearchArgs(BaseModel):
    query: str
    limit: int = 20


class SkillRenderArgs(BaseModel):
    names: list[str] = Field(default_factory=list)


def _resolve_skills(ctx: Any) -> SkillManager:
    mgr = getattr(ctx, "skills", None)
    if mgr is None:
        raise UsageError("Skills manager is not available in this kernel context.")
    return mgr  # type: ignore[no-any-return]


def _caller(ctx: Any) -> str:
    return str(getattr(ctx, "agent_id", "root") or "root")


def _handle_install(ctx: Any, args: SkillInstallArgs) -> dict[str, Any]:
    return _resolve_skills(ctx).install(
        args.source,
        installed_by=_caller(ctx),
        policy=getattr(ctx, "policy", None),
    )


def _handle_list(ctx: Any, args: SkillListArgs) -> dict[str, Any]:
    skills = _resolve_skills(ctx).list_skills(agent_id=_caller(ctx), enabled_only=args.enabled_only)
    return {"skills": skills, "count": len(skills)}


def _handle_show(ctx: Any, args: SkillNameArgs) -> dict[str, Any]:
    return _resolve_skills(ctx).show_skill(args.name, caller=_caller(ctx))


def _handle_enable(ctx: Any, args: SkillNameArgs) -> dict[str, Any]:
    return _resolve_skills(ctx).enable_skill(args.name, caller=_caller(ctx))


def _handle_disable(ctx: Any, args: SkillNameArgs) -> dict[str, Any]:
    return _resolve_skills(ctx).disable_skill(args.name, caller=_caller(ctx))


def _handle_rm(ctx: Any, args: SkillNameArgs) -> dict[str, Any]:
    return _resolve_skills(ctx).remove_skill(args.name, caller=_caller(ctx))


def _handle_search(ctx: Any, args: SkillSearchArgs) -> dict[str, Any]:
    results = _resolve_skills(ctx).search_skills(
        args.query, agent_id=_caller(ctx), limit=args.limit
    )
    return {"query": args.query, "skills": results, "count": len(results)}


def _handle_render(ctx: Any, args: SkillRenderArgs) -> dict[str, Any]:
    rendered = _resolve_skills(ctx).render_for_agent(_caller(ctx), args.names)
    return {"names": list(args.names), "rendered": rendered, "length": len(rendered)}


def register_skill_commands(registry: CommandRegistry) -> None:
    """Register ``skill.*`` kernel commands (idempotent)."""
    specs = [
        CommandSpec(
            name="skill.install",
            description="Install a SKILL.md package from a local directory or safe git URL.",
            args_model=SkillInstallArgs,
            required_capability="skill.manage",
            handler=_handle_install,
        ),
        CommandSpec(
            name="skill.list",
            description="List installed skills.",
            args_model=SkillListArgs,
            required_capability="skill.read",
            read_only=True,
            handler=_handle_list,
        ),
        CommandSpec(
            name="skill.show",
            description="Show metadata and instructions for an installed skill.",
            args_model=SkillNameArgs,
            required_capability="skill.read",
            read_only=True,
            handler=_handle_show,
        ),
        CommandSpec(
            name="skill.enable",
            description="Enable an installed skill.",
            args_model=SkillNameArgs,
            required_capability="skill.manage",
            handler=_handle_enable,
        ),
        CommandSpec(
            name="skill.disable",
            description="Disable an installed skill.",
            args_model=SkillNameArgs,
            required_capability="skill.manage",
            handler=_handle_disable,
        ),
        CommandSpec(
            name="skill.rm",
            description="Remove an installed skill.",
            args_model=SkillNameArgs,
            required_capability="skill.manage",
            handler=_handle_rm,
        ),
        CommandSpec(
            name="skill.search",
            description="Search installed skills by keyword scoring.",
            args_model=SkillSearchArgs,
            required_capability="skill.read",
            read_only=True,
            handler=_handle_search,
        ),
        CommandSpec(
            name="skill.render",
            description="Render combined prompt instructions for specified skills.",
            args_model=SkillRenderArgs,
            required_capability="skill.read",
            read_only=True,
            handler=_handle_render,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
