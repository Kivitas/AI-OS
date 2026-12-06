from __future__ import annotations

import json
import os
import re
import resource
import shlex
import shutil
import signal
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional, Sequence

from pydantic import BaseModel, Field, model_validator

from aios.core.errors import (
    AIOSError,
    ConflictError,
    NotFoundError,
    PolicyDeniedError,
    UsageError,
)
from aios.core.models import new_id, utc_now_iso
from aios.harnesses.base import (
    RAW_PROVIDER_ENV_KEYS,
    SENSITIVE_ENV_SUFFIXES,
    scrub_provider_env,
)
from aios.tools_os.workspace import Workspace, WorkspaceArgs

DEFAULT_TIMEOUT_S = 60.0
MAX_TIMEOUT_S = 600.0
DEFAULT_MAX_OUTPUT = 64 * 1024
MAX_STDIN_BYTES = 64 * 1024
DEFAULT_MAX_PROCESSES = 5
LOG_ROTATE_BYTES = 2 * 1024 * 1024
MAX_LOG_TAIL = 256 * 1024

_DEFAULT_PATH = "/usr/local/bin:/usr/bin:/bin"
_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_FORBIDDEN_ENV_PREFIXES = ("LD_", "DYLD_")
_FORBIDDEN_ENV_KEYS = frozenset({"HOME", "BASH_ENV", "ENV", "PYTHONSTARTUP", "IFS", "SHELLOPTS"})

SHELL_PROGRAMS = frozenset({"sh", "bash", "dash", "zsh", "ksh", "csh", "tcsh", "fish", "ash"})


# --------------------------------------------------------------------------- args


class ShellRunArgs(WorkspaceArgs):
    argv: Optional[list[str]] = Field(
        default=None, description="Program and arguments (preferred; no shell involved)."
    )
    command: Optional[str] = Field(
        default=None,
        description="Shell command string run via /bin/sh -c (requires the sh.exec_shell capability).",
    )
    cwd: str = "."
    timeout_s: float = Field(default=DEFAULT_TIMEOUT_S, gt=0, le=MAX_TIMEOUT_S)
    env: dict[str, str] = Field(default_factory=dict)
    stdin: Optional[str] = None
    max_output_bytes: int = Field(default=DEFAULT_MAX_OUTPUT, ge=1024, le=1024 * 1024)

    @model_validator(mode="after")
    def _exactly_one(self) -> "ShellRunArgs":
        if (self.argv is None) == (self.command is None):
            raise ValueError("Provide exactly one of 'argv' or 'command'")
        if self.argv is not None and (not self.argv or not all(isinstance(a, str) for a in self.argv)):
            raise ValueError("'argv' must be a non-empty list of strings")
        if self.command is not None and not self.command.strip():
            raise ValueError("'command' must not be empty")
        return self


class ShellSpawnArgs(WorkspaceArgs):
    argv: Optional[list[str]] = None
    command: Optional[str] = None
    cwd: str = "."
    env: dict[str, str] = Field(default_factory=dict)
    name: Optional[str] = Field(default=None, max_length=80)

    @model_validator(mode="after")
    def _exactly_one(self) -> "ShellSpawnArgs":
        if (self.argv is None) == (self.command is None):
            raise ValueError("Provide exactly one of 'argv' or 'command'")
        if self.argv is not None and (not self.argv or not all(isinstance(a, str) for a in self.argv)):
            raise ValueError("'argv' must be a non-empty list of strings")
        if self.command is not None and not self.command.strip():
            raise ValueError("'command' must not be empty")
        return self


class ShellPsArgs(BaseModel):
    agent_id: Optional[str] = Field(default=None, description="Root only: filter by agent.")
    status: Optional[str] = None
    limit: int = Field(default=100, ge=1, le=500)


class ShellLogsArgs(BaseModel):
    proc_id: str
    tail_bytes: int = Field(default=16 * 1024, ge=1, le=MAX_LOG_TAIL)
    tail: Optional[int] = Field(default=None, ge=1, le=50000, description="Return last N lines.")


class ShellKillArgs(BaseModel):
    proc_id: str
    force: bool = False
    grace_s: float = Field(default=3.0, ge=0, le=30)


# ------------------------------------------------------------------- redaction

_REDACTION_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"aios_(?:ag|rt)_[A-Za-z0-9_\-]+"), "[REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_\-]{8,}"), "[REDACTED]"),
    (re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{16,}"), "[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED]"),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=\-]{8,}"), "Bearer [REDACTED]"),
    (re.compile(r"\b0x[0-9a-fA-F]{64}\b"), "[REDACTED]"),
    (
        re.compile(
            r"(?i)\b([A-Z0-9_]*(?:API_KEY|APIKEY|SECRET|TOKEN|PASSPHRASE|PASSWORD))(\s*[=:]\s*)(?:\"[^\"\n]*\"|'[^'\n]*'|[^\s\"']+)"
        ),
        r"\1\2[REDACTED]",
    ),
    (re.compile(r"(?<=://)[^/@\s:]+:[^/@\s]+(?=@)"), "[REDACTED]"),
)


def _secret_env_values() -> list[str]:
    values: list[str] = []
    for key, value in os.environ.items():
        upper = key.upper()
        if (key in RAW_PROVIDER_ENV_KEYS or upper.endswith(SENSITIVE_ENV_SUFFIXES)) and len(value) >= 8:
            values.append(value)
    values.sort(key=len, reverse=True)
    return values


def redact_output(text: str) -> str:
    """Mask API keys, bearer tokens, agent tokens and secret env assignments in text."""
    if not text:
        return text
    for secret in _secret_env_values():
        if secret in text:
            text = text.replace(secret, "[REDACTED]")
    for pattern, repl in _REDACTION_PATTERNS:
        text = pattern.sub(repl, text)
    return text


# ----------------------------------------------------------------- risk classifier

_DEVICE_OK = frozenset(
    {"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/stdin", "/dev/tty", "/dev/zero"}
)
_PRIVILEGE_PROGRAMS = frozenset({"sudo", "su", "doas", "pkexec", "runuser", "run0"})
_ADMIN_PROGRAMS = frozenset(
    {
        "fdisk", "parted", "sfdisk", "wipefs", "mkswap", "swapon", "swapoff", "cryptsetup",
        "losetup", "mount", "umount", "insmod", "rmmod", "modprobe", "iptables", "ip6tables",
        "nft", "ufw", "useradd", "usermod", "userdel", "groupadd", "passwd", "chpasswd",
        "visudo", "crontab", "systemctl", "service", "reboot", "shutdown", "halt", "poweroff",
        "init", "telinit", "kexec", "chroot", "nsenter", "unshare", "setcap",
    }
)
_KILL_ALL_PROGRAMS = frozenset({"killall", "pkill", "skill"})
_WRAPPERS = frozenset(
    {"env", "nohup", "nice", "ionice", "timeout", "stdbuf", "exec", "command", "setsid",
     "time", "xargs", "busybox", "builtin"}
)
_MULTI_TARGET_WRITERS = frozenset(
    {"touch", "mkdir", "rmdir", "truncate", "shred", "unlink", "rm", "tee", "ln", "mv",
     "chmod", "chown", "chgrp", "mkfifo", "mknod"}
)
_DEST_LAST_WRITERS = frozenset({"cp", "install", "rsync", "scp"})
_RECURSIVE_FLAG_RE = re.compile(r"^-[A-Za-z]*[rR][A-Za-z]*$")
_TEXT_RULES: tuple[tuple[re.Pattern[str], str], ...] = (
    (
        re.compile(r"\b(?:curl|wget|fetch)\b[^|;&]*\|\s*(?:sudo\s+)?(?:/\S*/)?(?:ba|z|da|k|c|tc|)sh\b"),
        "pipes a download into a shell",
    ),
    (
        re.compile(
            r"\b(?:curl|wget)\b[^|;&]*\|\s*(?:sudo\s+)?(?:/\S*/)?(?:python[0-9.]*|perl|ruby|node)\b"
        ),
        "pipes a download into an interpreter",
    ),
    (
        re.compile(r"(?:\$\(|`|<\()\s*(?:curl|wget)\b"),
        "executes downloaded content",
    ),
    (re.compile(r"\bbase64\b[^|;&]*(?:-d|--decode)[^|;&]*\|\s*(?:ba|z|da|k|)sh\b"), "decodes and executes a payload"),
    (re.compile(r"/dev/(?:tcp|udp)/"), "opens a raw network socket (reverse shell pattern)"),
    (re.compile(r"\b(?:nc|ncat|netcat)\b[^|;&]*\s-[A-Za-z]*[ec]\b"), "netcat command execution"),
    (re.compile(r"\brm\b[^|;&]*--no-preserve-root"), "rm --no-preserve-root"),
    (re.compile(r"\bfind\s+/(?:\s|$)[^|;&]*(?:-delete|-exec\s+rm)"), "bulk delete from filesystem root"),
)
_FORK_BOMB_RE = re.compile(r"([A-Za-z_:][\w:]*)\(\)\s*\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;?\s*\1")


def _is_punct_token(tok: str) -> bool:
    return bool(tok) and all(c in ";&|()<>" for c in tok)


def _split_segments(command: str) -> tuple[list[list[str]], list[str]]:
    """Split a shell string into command segments and redirect targets (best effort)."""
    lex = shlex.shlex(command.replace("\n", " ; "), posix=True, punctuation_chars=True)
    lex.whitespace_split = True
    lex.commenters = ""
    segments: list[list[str]] = [[]]
    redirects: list[str] = []
    tokens = list(lex)
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if _is_punct_token(tok):
            if ">" in tok:
                if i + 1 < len(tokens):
                    target = tokens[i + 1]
                    if not _is_punct_token(target) and not re.fullmatch(r"\d+|-", target):
                        redirects.append(target)
                    i += 1
            elif "<" not in tok:
                if segments[-1]:
                    segments.append([])
            i += 1
            continue
        segments[-1].append(tok)
        i += 1
    return [s for s in segments if s], redirects


def _effective_program(tokens: Sequence[str]) -> tuple[str, list[str]]:
    """Strip env assignments and common wrappers; returns (program basename, args)."""
    idx = 0
    n = len(tokens)
    while idx < n:
        tok = tokens[idx]
        if "=" in tok and _ENV_KEY_RE.match(tok.split("=", 1)[0]):
            idx += 1
            continue
        base = os.path.basename(tok)
        if base in _WRAPPERS:
            idx += 1
            while idx < n and (
                tokens[idx].startswith("-")
                or re.fullmatch(r"[\d.]+[smhd]?", tokens[idx])
                or ("=" in tokens[idx] and _ENV_KEY_RE.match(tokens[idx].split("=", 1)[0]))
            ):
                idx += 1
            continue
        return base, list(tokens[idx + 1 :])
    return "", []


def is_shell_string_invocation(argv: Sequence[str]) -> Optional[str]:
    """If argv is ``<shell> -c <string>``, return the shell payload string."""
    prog, args = _effective_program(argv)
    if prog not in SHELL_PROGRAMS:
        return None
    for pos, arg in enumerate(args):
        if re.fullmatch(r"-[A-Za-z]*c[A-Za-z]*", arg):
            return args[pos + 1] if pos + 1 < len(args) else ""
    return None


@dataclass
class _PathJudge:
    workspace_root: Path
    cwd: Path
    home_dir: Optional[Path] = None

    def outside(self, token: str) -> bool:
        if token in _DEVICE_OK or token.startswith("/dev/fd/"):
            return False
        if token.startswith("~"):
            return True
        if re.match(r"^\$\{?HOME\}?(/|$)", token):
            return True
        if "$" in token or "`" in token:
            return False
        path = Path(os.path.normpath(os.path.join(str(self.cwd), token)))
        root = self.workspace_root
        return not (path == root or root in path.parents)

    def touches_home(self, token: str) -> bool:
        if self.home_dir is None:
            return False
        home = str(self.home_dir)
        if home not in token:
            return False
        root = str(self.workspace_root)
        return not (token == root or token.startswith(root + os.sep))


def _classify_segment(prog: str, args: list[str], judge: _PathJudge) -> list[str]:
    reasons: list[str] = []
    flags = [a for a in args if a.startswith("-") and a != "-"]
    operands = [a for a in args if not a.startswith("-") or a == "-"]
    if prog in _PRIVILEGE_PROGRAMS:
        reasons.append(f"privilege escalation via '{prog}'")
    if prog.startswith("mkfs") or prog in _ADMIN_PROGRAMS:
        reasons.append(f"system administration command '{prog}'")
    if prog in _KILL_ALL_PROGRAMS:
        reasons.append(f"'{prog}' may signal processes owned by other agents")
    if prog == "kill" and any(a in {"-1", "-KILL", "-9"} for a in args) and "-1" in args:
        reasons.append("kill -1 signals every process")
    if prog == "dd":
        for a in args:
            if a.startswith("of="):
                dest = a[3:]
                if dest.startswith("/dev/") and dest not in _DEVICE_OK:
                    reasons.append("dd writes to a block device")
                elif judge.outside(dest):
                    reasons.append("dd writes outside the workspace")
    if prog == "rm":
        recursive = any(_RECURSIVE_FLAG_RE.match(f) or f == "--recursive" for f in flags)
        for target in operands:
            stripped = target.rstrip("*").rstrip("/")
            if recursive and (stripped == "" or stripped in {"~", "$HOME", "${HOME}"} or ".." in Path(target).parts):
                reasons.append("recursive delete of root, home or a parent directory")
                break
    if prog in {"chmod", "chown", "chgrp"}:
        recursive = any(_RECURSIVE_FLAG_RE.match(f) or f == "--recursive" for f in flags)
        targets = operands[1:] if operands else []
        if recursive and any(judge.outside(t) for t in targets):
            reasons.append(f"recursive {prog} outside the workspace")
    if prog in _MULTI_TARGET_WRITERS:
        targets = operands[1:] if prog in {"chmod", "chown", "chgrp"} else operands
        if any(judge.outside(t) for t in targets):
            reasons.append(f"'{prog}' modifies paths outside the workspace")
    elif prog in _DEST_LAST_WRITERS and operands:
        if judge.outside(operands[-1]):
            reasons.append(f"'{prog}' writes outside the workspace")
    if prog == "find" and "-delete" in args and operands and judge.outside(operands[0]):
        reasons.append("find -delete outside the workspace")
    if prog == "sed" and any(re.fullmatch(r"-[A-Za-z]*i[A-Za-z]*|--in-place.*", f) for f in flags):
        if any(judge.outside(t) for t in operands[1:]):
            reasons.append("sed -i edits files outside the workspace")
    return reasons


def classify_command(
    *,
    argv: Optional[Sequence[str]] = None,
    command: Optional[str] = None,
    workspace_root: Path,
    cwd: Optional[Path] = None,
    home_dir: Optional[Path] = None,
) -> list[str]:
    """Return a list of human-readable risk reasons; empty means no high-risk pattern found.

    This is a heuristic gate for approval, *not* a sandbox: use the bwrap layer for
    real isolation. It catches destructive/privileged/exfiltrating idioms and writes
    that target paths outside the agent workspace.
    """
    judge = _PathJudge(workspace_root=workspace_root, cwd=cwd or workspace_root, home_dir=home_dir)
    reasons: list[str] = []

    def classify_string(text: str) -> None:
        squashed = re.sub(r"\s+", " ", text)
        for pattern, reason in _TEXT_RULES:
            if pattern.search(squashed):
                reasons.append(reason)
        if _FORK_BOMB_RE.search(squashed) or ":(){ :|:& };:" in squashed.replace("  ", " "):
            reasons.append("fork bomb pattern")
        try:
            segments, redirects = _split_segments(text)
        except ValueError:
            segments, redirects = [], []
            reasons.append("unparseable shell syntax")
        for target in redirects:
            if judge.outside(target):
                reasons.append(f"redirect writes outside the workspace ({target})")
        for seg in segments:
            prog, args = _effective_program(seg)
            if not prog:
                continue
            payload = is_shell_string_invocation(seg)
            if payload is not None:
                classify_string(payload)
            reasons.extend(_classify_segment(prog, args, judge))
            for tok in seg:
                if judge.touches_home(tok):
                    reasons.append("references the AIOS home directory")
                    break

    if command is not None:
        classify_string(command)
    if argv is not None:
        prog, args = _effective_program(argv)
        payload = is_shell_string_invocation(argv)
        if payload is not None:
            classify_string(payload)
        if prog:
            reasons.extend(_classify_segment(prog, args, judge))
        for tok in argv:
            if judge.touches_home(tok):
                reasons.append("references the AIOS home directory")
                break
    seen: set[str] = set()
    unique: list[str] = []
    for reason in reasons:
        if reason not in seen:
            seen.add(reason)
            unique.append(reason)
    return unique


# ------------------------------------------------------------- env and rlimits


def build_child_env(workspace_root: Path, extra: Optional[dict[str, str]] = None) -> dict[str, str]:
    """Minimal child environment: scrubbed of provider secrets, then allowlisted."""
    scrubbed = scrub_provider_env()
    env: dict[str, str] = {
        "PATH": scrubbed.get("PATH") or _DEFAULT_PATH,
        "HOME": str(workspace_root),
        "LANG": scrubbed.get("LANG") or "C.UTF-8",
        "TERM": "dumb",
    }
    tmp_dir = workspace_root / ".tmp"
    try:
        tmp_dir.mkdir(mode=0o700, exist_ok=True)
        env["TMPDIR"] = str(tmp_dir)
    except OSError:
        pass
    for key in ("LC_ALL", "LC_CTYPE", "TZ"):
        if key in scrubbed:
            env[key] = scrubbed[key]
    if extra:
        if len(extra) > 64:
            raise UsageError("Too many environment variables (max 64)")
        for key, value in extra.items():
            if not _ENV_KEY_RE.match(key):
                raise UsageError(f"Invalid environment variable name '{key}'")
            if key.upper() in _FORBIDDEN_ENV_KEYS or key.upper().startswith(_FORBIDDEN_ENV_PREFIXES):
                raise PolicyDeniedError(
                    f"Environment variable '{key}' may not be overridden",
                    details={"variable": key},
                )
            if len(value) > 8192 or "\x00" in value:
                raise UsageError(f"Invalid value for environment variable '{key}'")
            env[key] = value
    return env


@dataclass(frozen=True)
class ResourceLimits:
    """rlimits applied to child processes (``None`` skips a limit)."""

    cpu_s: Optional[int] = None
    address_space: Optional[int] = 4 * 1024**3
    nproc: Optional[int] = 4096
    fsize: Optional[int] = 256 * 1024**2
    nofile: Optional[int] = 512
    core: Optional[int] = 0

    def for_timeout(self, timeout_s: float) -> "ResourceLimits":
        cpu = int(min(timeout_s, MAX_TIMEOUT_S)) + 5 if self.cpu_s is None else self.cpu_s
        return ResourceLimits(cpu, self.address_space, self.nproc, self.fsize, self.nofile, self.core)


def _make_preexec(limits: Optional[ResourceLimits]) -> Optional[Callable[[], None]]:
    if limits is None:
        return None
    pairs: list[tuple[int, int]] = []
    if limits.cpu_s is not None:
        pairs.append((resource.RLIMIT_CPU, limits.cpu_s))
    if limits.address_space is not None:
        pairs.append((resource.RLIMIT_AS, limits.address_space))
    if limits.nproc is not None:
        pairs.append((resource.RLIMIT_NPROC, limits.nproc))
    if limits.fsize is not None:
        pairs.append((resource.RLIMIT_FSIZE, limits.fsize))
    if limits.nofile is not None:
        pairs.append((resource.RLIMIT_NOFILE, limits.nofile))
    if limits.core is not None:
        pairs.append((resource.RLIMIT_CORE, limits.core))

    def apply() -> None:
        for res, value in pairs:
            try:
                _soft, hard = resource.getrlimit(res)
                new = value if hard == resource.RLIM_INFINITY else min(value, hard)
                resource.setrlimit(res, (new, new))
            except (ValueError, OSError):
                continue

    return apply


# ---------------------------------------------------------------- bubblewrap


def bwrap_path() -> Optional[str]:
    return shutil.which("bwrap")


def build_bwrap_argv(
    argv: Sequence[str],
    *,
    workspace_root: Path,
    cwd: Path,
    home_dir: Optional[Path] = None,
    network: bool = False,
    bwrap: str = "bwrap",
) -> list[str]:
    """Wrap argv: read-only root, private /tmp, hidden AIOS home, writable workspace only."""
    wrapped = [
        bwrap,
        "--ro-bind", "/", "/",
        "--dev", "/dev",
        "--proc", "/proc",
        "--tmpfs", "/tmp",
    ]
    if home_dir is not None:
        wrapped += ["--tmpfs", str(home_dir)]
    wrapped += [
        "--bind", str(workspace_root), str(workspace_root),
        "--unshare-pid", "--unshare-ipc", "--unshare-uts",
    ]
    if not network:
        wrapped.append("--unshare-net")
    wrapped += [
        "--die-with-parent",
        "--new-session",
        "--cap-drop", "ALL",
        "--chdir", str(cwd),
        "--",
    ]
    wrapped += list(argv)
    return wrapped


# -------------------------------------------------------------- bounded runner


@dataclass
class RunResult:
    exit_code: int
    stdout: str
    stderr: str
    stdout_dropped: int
    stderr_dropped: int
    timed_out: bool
    duration_s: float


def _pump(stream: Any, sink: bytearray, cap: int, dropped: list[int]) -> None:
    try:
        while True:
            chunk = stream.read(65536)
            if not chunk:
                break
            room = cap - len(sink)
            if room > 0:
                sink += chunk[:room]
            dropped[0] += len(chunk) - max(room, 0) if room < len(chunk) else 0
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _killpg(pid: int, sig: int) -> None:
    try:
        os.killpg(pid, sig)
    except (ProcessLookupError, PermissionError):
        pass


def _decode_capped(data: bytes, dropped: int) -> str:
    text = data.decode("utf-8", errors="replace")
    text = redact_output(text)
    if dropped > 0:
        text += f"\n...[truncated {dropped} bytes]"
    return text


def run_bounded(
    argv: Sequence[str],
    *,
    cwd: Path,
    env: dict[str, str],
    timeout_s: float,
    stdin_data: Optional[bytes] = None,
    max_output: int = DEFAULT_MAX_OUTPUT,
    limits: Optional[ResourceLimits] = None,
) -> RunResult:
    """Run a process in its own session with capped output and a hard timeout."""
    start = time.monotonic()
    try:
        proc = subprocess.Popen(
            list(argv),
            cwd=str(cwd),
            env=env,
            stdin=subprocess.PIPE if stdin_data is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            bufsize=0,
            close_fds=True,
            start_new_session=True,
            preexec_fn=_make_preexec(limits),
        )
    except FileNotFoundError as exc:
        raise UsageError(
            f"Executable not found: {argv[0]}", details={"argv0": argv[0]}
        ) from exc
    except PermissionError as exc:
        raise PolicyDeniedError(
            f"Executable not permitted: {argv[0]}", details={"argv0": argv[0]}
        ) from exc
    except OSError as exc:
        raise UsageError(f"Failed to start process: {exc.strerror or exc}") from exc

    out_buf, err_buf = bytearray(), bytearray()
    out_drop, err_drop = [0], [0]
    threads = [
        threading.Thread(target=_pump, args=(proc.stdout, out_buf, max_output, out_drop), daemon=True),
        threading.Thread(target=_pump, args=(proc.stderr, err_buf, max_output, err_drop), daemon=True),
    ]
    if stdin_data is not None:

        def feed() -> None:
            try:
                assert proc.stdin is not None
                proc.stdin.write(stdin_data)
            except (OSError, ValueError):
                pass
            finally:
                try:
                    if proc.stdin is not None:
                        proc.stdin.close()
                except OSError:
                    pass

        threads.append(threading.Thread(target=feed, daemon=True))
    for t in threads:
        t.start()

    timed_out = False
    try:
        proc.wait(timeout=timeout_s)
    except subprocess.TimeoutExpired:
        timed_out = True
        _killpg(proc.pid, signal.SIGKILL)
        proc.wait()
    # Reap anything left in the process group (background children holding the pipes).
    for t in threads[:2]:
        t.join(timeout=0.5)
    if any(t.is_alive() for t in threads[:2]):
        _killpg(proc.pid, signal.SIGKILL)
        for t in threads[:2]:
            t.join(timeout=2.0)
    else:
        _killpg(proc.pid, signal.SIGKILL)

    code = proc.returncode
    return RunResult(
        exit_code=int(code) if code is not None else -1,
        stdout=_decode_capped(bytes(out_buf), out_drop[0]),
        stderr=_decode_capped(bytes(err_buf), err_drop[0]),
        stdout_dropped=out_drop[0],
        stderr_dropped=err_drop[0],
        timed_out=timed_out,
        duration_s=time.monotonic() - start,
    )


# ------------------------------------------------------------ process tracking


class _RotatingLog:
    """Append-only log with a single rotation (``.log`` + ``.log.1``)."""

    def __init__(self, path: Path, max_bytes: int = LOG_ROTATE_BYTES) -> None:
        self.path = path
        self.max_bytes = max_bytes
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self._fh = os.fdopen(os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "ab")
        self._size = 0
        self.rotated = False

    def write(self, data: bytes) -> None:
        with self._lock:
            if self._fh.closed:
                return
            if self._size + len(data) > self.max_bytes:
                self._fh.close()
                os.replace(str(self.path), str(self.path) + ".1")
                self._fh = os.fdopen(
                    os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600), "ab"
                )
                self._size = 0
                self.rotated = True
            self._fh.write(data)
            self._fh.flush()
            self._size += len(data)

    def close(self) -> None:
        with self._lock:
            if not self._fh.closed:
                self._fh.close()


def read_log_tail(path: Path, tail_bytes: int) -> tuple[bytes, bool]:
    """Read the last ``tail_bytes`` across ``.log.1`` and ``.log``; returns (data, truncated)."""
    chunks: list[bytes] = []
    prev = Path(str(path) + ".1")
    truncated = prev.exists()
    cur = b""
    try:
        with open(path, "rb") as fh:
            size = os.fstat(fh.fileno()).st_size
            fh.seek(max(0, size - tail_bytes))
            cur = fh.read(tail_bytes)
            if size > tail_bytes:
                truncated = True
    except OSError:
        cur = b""
    if len(cur) < tail_bytes and prev.exists():
        try:
            with open(prev, "rb") as fh:
                size = os.fstat(fh.fileno()).st_size
                need = tail_bytes - len(cur)
                fh.seek(max(0, size - need))
                chunks.append(fh.read(need))
                truncated = size > need or True if not chunks[-1] else truncated
        except OSError:
            pass
    chunks.append(cur)
    return b"".join(chunks), truncated


@dataclass
class _Tracked:
    proc_id: str
    agent_id: str
    proc: subprocess.Popen[bytes]
    log: _RotatingLog
    log_path: Path
    killed: bool = False
    finalized: bool = False
    done_event: threading.Event = field(default_factory=threading.Event)
    threads: list[threading.Thread] = field(default_factory=list)


class ProcessManager:
    """Tracks background processes per agent in memory and in ``os_processes``."""

    def __init__(
        self,
        store: Any,
        logs_dir: Path,
        bus: Any = None,
        max_per_agent: int = DEFAULT_MAX_PROCESSES,
    ) -> None:
        self.store = store
        self.logs_dir = logs_dir
        self.bus = bus
        self.max_per_agent = max_per_agent
        self._lock = threading.RLock()
        self._tracked: dict[str, _Tracked] = {}
        self._mark_orphans()

    # -- persistence
    def _mark_orphans(self) -> None:
        try:
            self.store.execute(
                "UPDATE os_processes SET status = 'lost', updated_at = ? WHERE status = 'running'",
                (utc_now_iso(),),
            )
        except Exception:
            pass

    def _emit(self, topic: str, agent_id: str, payload: dict[str, Any]) -> None:
        if self.bus is None:
            return
        try:
            self.bus.publish(topic, payload, agent_id=agent_id)
        except Exception:
            pass

    def _row(self, proc_id: str) -> Optional[dict[str, Any]]:
        row = self.store.fetchone("SELECT * FROM os_processes WHERE proc_id = ?", (proc_id,))
        return self._row_dict(row) if row is not None else None

    @staticmethod
    def _row_dict(row: Any) -> dict[str, Any]:
        return {
            "proc_id": row["proc_id"],
            "agent_id": row["agent_id"],
            "argv": json.loads(row["argv_json"]),
            "cwd": row["cwd"],
            "pid": row["pid"],
            "status": row["status"],
            "exit_code": row["exit_code"],
            "created_at": row["created_at"],
            "updated_at": row["updated_at"],
        }

    # -- lifecycle
    def running_count(self, agent_id: str) -> int:
        with self._lock:
            return sum(
                1
                for t in self._tracked.values()
                if t.agent_id == agent_id and not t.finalized and t.proc.poll() is None
            )

    def spawn(
        self,
        agent_id: str,
        argv: Sequence[str],
        *,
        display_argv: Sequence[str],
        cwd: Path,
        display_cwd: str,
        env: dict[str, str],
        limits: Optional[ResourceLimits],
        name: Optional[str] = None,
    ) -> dict[str, Any]:
        with self._lock:
            if self.running_count(agent_id) >= self.max_per_agent:
                raise ConflictError(
                    f"Agent '{agent_id}' already has {self.max_per_agent} running background processes",
                    details={"agent_id": agent_id, "max_processes": self.max_per_agent},
                )
            proc_id = new_id("proc")
            log_path = self.logs_dir / f"{proc_id}.log"
            log = _RotatingLog(log_path)
            try:
                proc = subprocess.Popen(
                    list(argv),
                    cwd=str(cwd),
                    env=env,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    bufsize=0,
                    close_fds=True,
                    start_new_session=True,
                    preexec_fn=_make_preexec(limits),
                )
            except FileNotFoundError as exc:
                log.close()
                raise UsageError(f"Executable not found: {argv[0]}") from exc
            except OSError as exc:
                log.close()
                raise UsageError(f"Failed to start process: {exc.strerror or exc}") from exc
            now = utc_now_iso()
            safe_argv = [redact_output(a) for a in display_argv]
            self.store.execute(
                """
                INSERT INTO os_processes
                    (proc_id, agent_id, argv_json, cwd, pid, status, exit_code, log_path, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, 'running', NULL, ?, ?, ?)
                """,
                (proc_id, agent_id, json.dumps(safe_argv), display_cwd, proc.pid, str(log_path), now, now),
            )
            tracked = _Tracked(proc_id=proc_id, agent_id=agent_id, proc=proc, log=log, log_path=log_path)
            self._tracked[proc_id] = tracked

        def pump() -> None:
            stream = proc.stdout
            try:
                while stream is not None:
                    chunk = stream.read(65536)
                    if not chunk:
                        break
                    log.write(chunk)
            except (OSError, ValueError):
                pass
            finally:
                try:
                    if stream is not None:
                        stream.close()
                except OSError:
                    pass

        def watch() -> None:
            proc.wait()
            self._finalize(tracked)

        for target in (pump, watch):
            t = threading.Thread(target=target, daemon=True, name=f"aios-os-{proc_id}")
            t.start()
            tracked.threads.append(t)
        self._emit(
            "os.process.started",
            agent_id,
            {"proc_id": proc_id, "pid": proc.pid, "argv": safe_argv, "name": name},
        )
        return {
            "proc_id": proc_id,
            "pid": proc.pid,
            "status": "running",
            "argv": safe_argv,
            "cwd": display_cwd,
            "log_path": str(log_path),
        }

    def _finalize(self, tracked: _Tracked) -> None:
        with self._lock:
            if tracked.finalized:
                already = True
            else:
                already = False
                tracked.finalized = True
                code = tracked.proc.poll()
                status = "killed" if tracked.killed else "exited"
        if already:
            tracked.done_event.wait(timeout=5.0)
            return
        try:
            # Kill stragglers in the group and let the pump drain.
            _killpg(tracked.proc.pid, signal.SIGKILL)
            for t in tracked.threads:
                if t is not threading.current_thread() and t.name.startswith("aios-os-") and not t.name.endswith("watch"):
                    t.join(timeout=1.0)
            tracked.log.close()
            try:
                self.store.execute(
                    "UPDATE os_processes SET status = ?, exit_code = ?, updated_at = ? WHERE proc_id = ?",
                    (status, code, utc_now_iso(), tracked.proc_id),
                )
            except Exception:
                pass
            self._emit(
                "os.process.exited",
                tracked.agent_id,
                {"proc_id": tracked.proc_id, "status": status, "exit_code": code},
            )
        finally:
            tracked.done_event.set()

    def _reconcile(self, proc_id: str) -> None:
        with self._lock:
            tracked = self._tracked.get(proc_id)
        if tracked is not None and tracked.proc.poll() is not None:
            self._finalize(tracked)

    def _get_owned(self, caller: str, proc_id: str) -> dict[str, Any]:
        row = self._row(proc_id)
        if row is None or (caller != "root" and row["agent_id"] != caller):
            raise NotFoundError(f"Process '{proc_id}' not found", details={"proc_id": proc_id})
        return row

    def ps(
        self,
        caller: str,
        agent_filter: Optional[str] = None,
        status: Optional[str] = None,
        limit: int = 100,
    ) -> dict[str, Any]:
        with self._lock:
            ids = list(self._tracked)
        for pid_ in ids:
            self._reconcile(pid_)
        clauses: list[str] = []
        params: list[Any] = []
        if caller != "root":
            clauses.append("agent_id = ?")
            params.append(caller)
        elif agent_filter:
            clauses.append("agent_id = ?")
            params.append(agent_filter)
        if status:
            clauses.append("status = ?")
            params.append(status)
        where = (" WHERE " + " AND ".join(clauses)) if clauses else ""
        rows = self.store.fetchall(
            f"SELECT * FROM os_processes{where} ORDER BY created_at DESC, proc_id DESC LIMIT ?",
            (*params, limit),
        )
        return {"processes": [self._row_dict(r) for r in rows]}

    def logs(
        self,
        caller: str,
        proc_id: str,
        tail_bytes: int = 16 * 1024,
        tail: Optional[int] = None,
    ) -> dict[str, Any]:
        self._reconcile(proc_id)
        row = self._get_owned(caller, proc_id)
        path_row = self.store.fetchone("SELECT log_path FROM os_processes WHERE proc_id = ?", (proc_id,))
        log_path = Path(path_row["log_path"]) if path_row and path_row["log_path"] else None
        data, truncated = (b"", False)
        if log_path is not None:
            data, truncated = read_log_tail(log_path, min(tail_bytes, MAX_LOG_TAIL))
        text = redact_output(data.decode("utf-8", errors="replace"))
        if tail is not None:
            lines = text.splitlines()
            if len(lines) > tail:
                text = "\n".join(lines[-tail:])
                truncated = True
        return {
            "proc_id": proc_id,
            "status": row["status"],
            "exit_code": row["exit_code"],
            "log": text,
            "truncated": truncated,
        }

    def kill(
        self,
        caller: str,
        proc_id: str,
        force: bool = False,
        grace_s: float = 3.0,
    ) -> dict[str, Any]:
        self._reconcile(proc_id)
        row = self._get_owned(caller, proc_id)
        with self._lock:
            tracked = self._tracked.get(proc_id)
        if tracked is None or row["status"] != "running":
            return {"proc_id": proc_id, "status": row["status"], "exit_code": row["exit_code"], "signaled": False}
        tracked.killed = True
        _killpg(tracked.proc.pid, signal.SIGKILL if force else signal.SIGTERM)
        deadline = time.monotonic() + (0.0 if force else grace_s)
        while tracked.proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.02)
        if tracked.proc.poll() is None:
            _killpg(tracked.proc.pid, signal.SIGKILL)
        try:
            tracked.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
        self._finalize(tracked)
        final = self._row(proc_id) or row
        return {
            "proc_id": proc_id,
            "status": final["status"],
            "exit_code": final["exit_code"],
            "signaled": True,
        }

    def shutdown_all(self) -> int:
        """Terminate every tracked background process (daemon shutdown)."""
        with self._lock:
            live = [t for t in self._tracked.values() if not t.finalized]
        for t in live:
            t.killed = True
            _killpg(t.proc.pid, signal.SIGTERM)
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline and any(t.proc.poll() is None for t in live):
            time.sleep(0.02)
        for t in live:
            if t.proc.poll() is None:
                _killpg(t.proc.pid, signal.SIGKILL)
            try:
                t.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
            self._finalize(t)
        return len(live)


# --------------------------------------------------------------------- the tool


def _fmt_sandbox(info: dict[str, Any]) -> dict[str, Any]:
    return {k: v for k, v in info.items() if v is not None}


class ShellTool:
    """Policy-gated shell execution inside an agent workspace."""

    def __init__(
        self,
        *,
        home_dir: Path,
        processes: ProcessManager,
        agent_meta: Callable[[str], dict[str, Any]],
        has_capability: Callable[[str, str], bool],
        limits: Optional[ResourceLimits] = None,
    ) -> None:
        self.home_dir = home_dir
        self.processes = processes
        self._agent_meta = agent_meta
        self._has_capability = has_capability
        self.limits = limits or ResourceLimits()

    # -- planning shared by run/spawn
    def _plan(
        self,
        agent_id: str,
        ws: Workspace,
        argv: Optional[Sequence[str]],
        command: Optional[str],
        cwd: str,
        env_extra: dict[str, str],
    ) -> tuple[list[str], list[str], Path, dict[str, str], dict[str, Any]]:
        cwd_path = ws.resolve(cwd)
        if not cwd_path.is_dir():
            raise NotFoundError(f"Working directory not found: {cwd}", details={"cwd": cwd})
        is_root = agent_id == "root"
        if command is not None:
            shell_payload: Optional[str] = command
            run_argv = ["/bin/sh", "-c", command]
        else:
            run_argv = list(argv or [])
            shell_payload = is_shell_string_invocation(run_argv)
        if shell_payload is not None and not (is_root or self._has_capability(agent_id, "sh.exec_shell")):
            raise PolicyDeniedError(
                f"Agent '{agent_id}' lacks capability 'sh.exec_shell' required for shell command strings",
                details={"agent_id": agent_id, "capability": "sh.exec_shell"},
            )
        reasons = classify_command(
            argv=run_argv if command is None else None,
            command=command,
            workspace_root=ws.root,
            cwd=cwd_path,
            home_dir=self.home_dir,
        )
        if reasons and not (is_root or self._has_capability(agent_id, "sh.unsafe")):
            from aios.core.errors import ApprovalRequiredError

            raise ApprovalRequiredError(
                "High-risk command requires approval: " + "; ".join(reasons),
                details={"agent_id": agent_id, "reasons": reasons, "capability": "sh.unsafe"},
            )
        env = build_child_env(ws.root, env_extra)
        meta = self._agent_meta(agent_id)
        final_argv, sandbox_info = self._apply_sandbox(meta, run_argv, ws, cwd_path)
        return run_argv, final_argv, cwd_path, env, sandbox_info

    def _apply_sandbox(
        self,
        meta: dict[str, Any],
        argv: list[str],
        ws: Workspace,
        cwd: Path,
    ) -> tuple[list[str], dict[str, Any]]:
        requested = str(meta.get("sandbox", "") or "").lower()
        info: dict[str, Any] = {"requested": requested or "none", "active": False}
        if requested != "bwrap":
            return argv, info
        exe = bwrap_path()
        if exe is None:
            if meta.get("sandbox_required"):
                raise PolicyDeniedError(
                    "Sandbox 'bwrap' is required for this agent but bubblewrap is not installed",
                    details={"sandbox": "bwrap"},
                )
            info["reason"] = "bwrap not found on PATH; running without isolation"
            return argv, info
        network = bool(meta.get("network", False))
        wrapped = build_bwrap_argv(
            argv,
            workspace_root=ws.root,
            cwd=cwd,
            home_dir=self.home_dir,
            network=network,
            bwrap=exe,
        )
        info.update(active=True, network=network)
        return wrapped, info

    # -- sh.run
    def run(
        self,
        agent_id: str,
        ws: Workspace,
        *,
        argv: Optional[Sequence[str]] = None,
        command: Optional[str] = None,
        cwd: str = ".",
        timeout_s: float = DEFAULT_TIMEOUT_S,
        env: Optional[dict[str, str]] = None,
        stdin: Optional[str] = None,
        max_output_bytes: int = DEFAULT_MAX_OUTPUT,
    ) -> dict[str, Any]:
        stdin_bytes: Optional[bytes] = None
        if stdin is not None:
            stdin_bytes = stdin.encode("utf-8")
            if len(stdin_bytes) > MAX_STDIN_BYTES:
                raise UsageError(f"stdin exceeds {MAX_STDIN_BYTES} bytes")
        timeout = min(float(timeout_s), MAX_TIMEOUT_S)
        run_argv, final_argv, cwd_path, child_env, sandbox = self._plan(
            agent_id, ws, argv, command, cwd, env or {}
        )
        result = run_bounded(
            final_argv,
            cwd=ws.root if sandbox.get("active") else cwd_path,
            env=child_env,
            timeout_s=timeout,
            stdin_data=stdin_bytes,
            max_output=max_output_bytes,
            limits=self.limits.for_timeout(timeout),
        )
        return {
            "argv": [redact_output(a) for a in run_argv],
            "cwd": ws.relative(cwd_path),
            "exit_code": result.exit_code,
            "stdout": result.stdout,
            "stderr": result.stderr,
            "stdout_truncated": result.stdout_dropped > 0,
            "stderr_truncated": result.stderr_dropped > 0,
            "timed_out": result.timed_out,
            "duration_ms": round(result.duration_s * 1000.0, 3),
            "sandbox": _fmt_sandbox(sandbox),
        }

    # -- sh.spawn
    def spawn(
        self,
        agent_id: str,
        ws: Workspace,
        *,
        argv: Optional[Sequence[str]] = None,
        command: Optional[str] = None,
        cwd: str = ".",
        env: Optional[dict[str, str]] = None,
        name: Optional[str] = None,
    ) -> dict[str, Any]:
        run_argv, final_argv, cwd_path, child_env, sandbox = self._plan(
            agent_id, ws, argv, command, cwd, env or {}
        )
        limits = ResourceLimits(
            cpu_s=None,
            address_space=self.limits.address_space,
            nproc=self.limits.nproc,
            fsize=self.limits.fsize,
            nofile=self.limits.nofile,
            core=self.limits.core,
        )
        info = self.processes.spawn(
            agent_id,
            final_argv,
            display_argv=run_argv,
            cwd=ws.root if sandbox.get("active") else cwd_path,
            display_cwd=ws.relative(cwd_path),
            env=child_env,
            limits=limits,
            name=name,
        )
        info["sandbox"] = _fmt_sandbox(sandbox)
        return info


__all__ = [
    "ProcessManager",
    "ResourceLimits",
    "RunResult",
    "ShellKillArgs",
    "ShellLogsArgs",
    "ShellPsArgs",
    "ShellRunArgs",
    "ShellSpawnArgs",
    "ShellTool",
    "bwrap_path",
    "build_bwrap_argv",
    "build_child_env",
    "classify_command",
    "is_shell_string_invocation",
    "redact_output",
    "run_bounded",
]
