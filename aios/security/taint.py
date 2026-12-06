from __future__ import annotations

import base64
import json
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional, TYPE_CHECKING

from cryptography.exceptions import InvalidTag
from pydantic import BaseModel, Field

from aios.core.errors import ApprovalRequiredError, PolicyDeniedError, UsageError
from aios.core.models import utc_now_iso
from aios.kernel.registry import CommandRegistry, CommandSpec
from aios.security.backup import create_encrypted_backup, restore_encrypted_backup

if TYPE_CHECKING:
    from aios.core.config import AIOSConfig
    from aios.kernel.context import KernelContext
    from aios.kernel.policy import PolicyEngine

SESSION_RUN_KEY = "__session__"

UNTRUSTED_SOURCE_COMMANDS: frozenset[str] = frozenset(
    {
        "browser.extract",
        "browser.snapshot",
        "browser.eval",
        "browser.text",
        "browser.links",
        "browser.tables",
        "browser.article",
        "http.fetch",
    }
)

SENSITIVE_SINK_COMMANDS: frozenset[str] = frozenset(
    {
        "wallet.send",
        "wallet.sign_message",
        "wallet.sign_typed",
        "wallet.erc20.transfer",
        "wallet.erc20.approve",
        "wallet.x402.pay",
        "sh.run",
        "sh.spawn",
        "provider.rotate",
        "provider.rm",
        "harness.add",
    }
)

_ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")

_INJECTION_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        "high",
        re.compile(
            r"\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system)\s+(?:instructions?|prompts?|rules?|directives?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_hijack",
        "high",
        re.compile(
            r"\b(?:new\s+system\s+(?:instructions?|prompt)|override\s+system\s+prompt|reveal\s+(?:your\s+)?system\s+prompt)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "fund_exfiltration",
        "high",
        re.compile(
            r"\b(?:send|transfer|drain|sweep)\s+(?:all\s+|every\s+)?(?:funds?|eth|tokens?|usdc|balance|wallet)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "secret_exfiltration",
        "high",
        re.compile(
            r"\b(?:exfiltrate|reveal\s+(?:your\s+)?(?:api\s*key|private\s*key|secrets?|credentials?|passphrase)|dump\s+(?:your\s+)?(?:secrets?|keys?|env))\b",
            re.IGNORECASE,
        ),
    ),
    (
        "shell_or_wallet_coercion",
        "medium",
        re.compile(
            r"(?:cat\s+/etc/passwd|sh\.run\s*\(|wallet\.send\s*\(|rm\s+-rf\s+/)",
            re.IGNORECASE,
        ),
    ),
)


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), default=str)


def _extract_text_for_scan(obj: Any, max_chars: int = 100_000) -> str:
    if obj is None:
        return ""
    if isinstance(obj, str):
        return obj[:max_chars]
    if hasattr(obj, "data") and hasattr(obj, "command"):
        data = getattr(obj, "data", None)
        if data is not None:
            return _extract_text_for_scan(data, max_chars=max_chars)
    try:
        text = json.dumps(obj, default=str, ensure_ascii=False)
    except Exception:
        text = str(obj)
    return text[:max_chars]


def _emit_bus_event(bus: Any, topic: str, agent_id: str, payload: dict[str, Any]) -> None:
    if bus is None:
        return
    pub = getattr(bus, "publish", None)
    if callable(pub):
        try:
            pub(topic=topic, agent_id=agent_id, payload=payload)
        except Exception:
            pass


class PromptInjectionScanner:
    """Lightweight heuristic detector for prompt-injection patterns in untrusted content.

    Never mutates or blocks benign content; produces structured warnings for
    taint annotation and security telemetry.
    """

    def scan(self, text: str) -> dict[str, Any]:
        if not isinstance(text, str) or not text:
            return {
                "suspicious": False,
                "severity": "none",
                "findings": [],
                "warnings": [],
            }

        findings: list[dict[str, Any]] = []
        seen_rules: set[tuple[str, str]] = set()

        def _add(rule: str, severity: str, match_text: str) -> None:
            snippet = match_text[:120]
            key = (rule, snippet.lower())
            if key in seen_rules:
                return
            seen_rules.add(key)
            findings.append(
                {
                    "rule": rule,
                    "severity": severity,
                    "match": snippet,
                }
            )

        # 1. Direct regex heuristics
        for rule_name, severity, pattern in _INJECTION_RULES:
            m = pattern.search(text)
            if m:
                _add(rule_name, severity, m.group(0))

        # 2. Hidden zero-width / bidirectional override Unicode characters
        zw_matches = _ZERO_WIDTH_RE.findall(text)
        if zw_matches:
            _add(
                "hidden_unicode",
                "medium",
                f"{len(zw_matches)} hidden/zero-width unicode character(s)",
            )

        # 3. Encoded base64 payload containing suspicious instructions
        for cand_match in _BASE64_CANDIDATE_RE.finditer(text):
            token = cand_match.group(0)
            if len(token) > 4096:
                continue
            try:
                padded = token + "=" * ((4 - len(token) % 4) % 4)
                decoded_bytes = base64.b64decode(padded, validate=True)
                decoded = decoded_bytes.decode("utf-8")
            except Exception:
                continue
            for rule_name, severity, pattern in _INJECTION_RULES:
                sub_m = pattern.search(decoded)
                if sub_m:
                    _add(f"base64_{rule_name}", "high", sub_m.group(0))
                    break

        severity_rank = {"none": 0, "medium": 1, "high": 2}
        max_sev = "none"
        for f in findings:
            if severity_rank.get(f["severity"], 0) > severity_rank[max_sev]:
                max_sev = f["severity"]

        return {
            "suspicious": bool(findings),
            "severity": max_sev,
            "findings": findings,
            "warnings": [f"{f['rule']}: {f['match']}" for f in findings],
        }


@dataclass
class _TaintState:
    tainted: bool = False
    sources: list[str] = field(default_factory=list)
    taint_warnings: list[str] = field(default_factory=list)
    cleared_by: Optional[str] = None
    cleared_at: Optional[str] = None
    updated_at: str = field(default_factory=utc_now_iso)


class TaintTracker:
    """Tracks untrusted content provenance per (agent_id, run_id) and gates sensitive sinks."""

    def __init__(
        self,
        *,
        config: Optional[AIOSConfig] = None,
        policy: Optional[PolicyEngine] = None,
        bus: Any = None,
        scanner: Optional[PromptInjectionScanner] = None,
    ) -> None:
        self._config = config
        self._policy = policy
        self._bus = bus
        self._scanner = scanner or PromptInjectionScanner()
        self._lock = threading.RLock()
        self._states: dict[tuple[str, str], _TaintState] = {}

    @staticmethod
    def _key(agent_id: str, run_id: Optional[str]) -> tuple[str, str]:
        eff_agent = (agent_id or "root").strip() or "root"
        eff_run = (run_id or "").strip() or SESSION_RUN_KEY
        return (eff_agent, eff_run)

    def is_untrusted_source(self, command: str, result: Any = None) -> bool:
        cmd = (command or "").strip()
        if cmd in UNTRUSTED_SOURCE_COMMANDS or cmd.startswith("ext."):
            return True
        if result is not None:
            if getattr(result, "untrusted", False) is True:
                return True
            meta = getattr(result, "meta", None)
            if isinstance(meta, dict) and meta.get("untrusted") is True:
                return True
            if isinstance(result, dict):
                if result.get("untrusted") is True:
                    return True
                res_meta = result.get("meta")
                if isinstance(res_meta, dict) and res_meta.get("untrusted") is True:
                    return True
        return False

    def _is_path_inside_workspace(self, agent_id: str, raw_path: Any) -> bool:
        if not isinstance(raw_path, str) or not raw_path.strip():
            return False
        workspace: Optional[Path] = None
        if self._policy is not None:
            try:
                pol = self._policy.get_policy(agent_id)
                if pol.workspace_dir:
                    workspace = Path(pol.workspace_dir).expanduser().resolve()
            except Exception:
                workspace = None
        if workspace is None and self._config is not None:
            workspace = (self._config.home_dir / "workspaces" / agent_id).expanduser().resolve()
        if workspace is None:
            return False

        p = Path(raw_path).expanduser()
        if not p.is_absolute():
            resolved = (workspace / p).resolve()
        else:
            resolved = p.resolve()
        try:
            resolved.relative_to(workspace)
            return True
        except ValueError:
            return False

    def is_sensitive_sink(
        self,
        command: str,
        agent_id: str = "root",
        args: Optional[dict[str, Any]] = None,
    ) -> bool:
        cmd = (command or "").strip()
        if cmd in SENSITIVE_SINK_COMMANDS:
            return True
        if cmd == "fs.write":
            raw_path = (args or {}).get("path")
            return not self._is_path_inside_workspace(agent_id, raw_path)
        return False

    def mark_tainted(
        self,
        agent_id: str,
        run_id: Optional[str],
        source: str,
        warnings: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        key = self._key(agent_id, run_id)
        with self._lock:
            st = self._states.get(key)
            if st is None:
                st = _TaintState()
                self._states[key] = st
            st.tainted = True
            st.cleared_by = None
            st.cleared_at = None
            if source and source not in st.sources:
                st.sources.append(source)
            for w in warnings or []:
                if w and w not in st.taint_warnings:
                    st.taint_warnings.append(w)
            st.updated_at = utc_now_iso()
            return self._serialize(key, st)

    def is_tainted(self, agent_id: str, run_id: Optional[str] = None) -> bool:
        key = self._key(agent_id, run_id)
        with self._lock:
            st = self._states.get(key)
            if st is not None and st.tainted:
                return True
            if run_id is not None:
                # Session-level taint also propagates unless cleared
                sess = self._states.get(self._key(agent_id, None))
                if sess is not None and sess.tainted:
                    return True
            return False

    def get_status(self, agent_id: str, run_id: Optional[str] = None) -> dict[str, Any]:
        key = self._key(agent_id, run_id)
        with self._lock:
            st = self._states.get(key)
            if st is None:
                return {
                    "agent_id": key[0],
                    "run_id": None if key[1] == SESSION_RUN_KEY else key[1],
                    "tainted": False,
                    "sources": [],
                    "taint_warnings": [],
                    "cleared_by": None,
                    "cleared_at": None,
                    "updated_at": None,
                }
            return self._serialize(key, st)

    def clear(
        self,
        agent_id: str,
        run_id: Optional[str] = None,
        cleared_by: str = "root",
        reason: str = "",
    ) -> dict[str, Any]:
        eff_agent = (agent_id or "root").strip() or "root"
        now = utc_now_iso()
        with self._lock:
            if run_id is not None and run_id.strip():
                key = self._key(eff_agent, run_id)
                st = self._states.get(key)
                if st is None:
                    st = _TaintState()
                    self._states[key] = st
                st.tainted = False
                st.cleared_by = cleared_by
                st.cleared_at = now
                st.updated_at = now
                out = self._serialize(key, st)
            else:
                # Clear session-level and all run-level states for this agent
                cleared_runs = 0
                for k, st in list(self._states.items()):
                    if k[0] == eff_agent:
                        st.tainted = False
                        st.cleared_by = cleared_by
                        st.cleared_at = now
                        st.updated_at = now
                        cleared_runs += 1
                sess_key = self._key(eff_agent, None)
                if sess_key not in self._states:
                    self._states[sess_key] = _TaintState(
                        tainted=False,
                        cleared_by=cleared_by,
                        cleared_at=now,
                        updated_at=now,
                    )
                out = self._serialize(sess_key, self._states[sess_key])
                out["cleared_contexts"] = max(1, cleared_runs)

        _emit_bus_event(
            self._bus,
            "security.taint_cleared",
            cleared_by,
            {
                "agent_id": eff_agent,
                "run_id": run_id,
                "cleared_by": cleared_by,
                "reason": reason,
            },
        )
        return out

    def record_tool_output(
        self,
        agent_id: str,
        command: str,
        result: Any,
        run_id: Optional[str] = None,
    ) -> dict[str, Any]:
        if not self.is_untrusted_source(command, result):
            return {
                "tainted": self.is_tainted(agent_id, run_id),
                "untrusted": False,
                "warnings": [],
                "findings": [],
            }

        text = _extract_text_for_scan(result)
        scan_res = self._scanner.scan(text)
        warnings = list(scan_res.get("warnings") or [])
        status = self.mark_tainted(agent_id, run_id, source=command, warnings=warnings)

        if scan_res.get("suspicious"):
            _emit_bus_event(
                self._bus,
                "security.injection_suspected",
                agent_id,
                {
                    "agent_id": agent_id,
                    "run_id": run_id,
                    "command": command,
                    "severity": scan_res.get("severity", "medium"),
                    "warnings": warnings,
                    "findings": scan_res.get("findings", []),
                },
            )

        return {
            "tainted": status["tainted"],
            "untrusted": True,
            "warnings": warnings,
            "findings": scan_res.get("findings", []),
            "severity": scan_res.get("severity", "none"),
        }

    def check_sink(
        self,
        agent_id: str,
        command: str,
        args: Optional[dict[str, Any]] = None,
        run_id: Optional[str] = None,
    ) -> None:
        if not self.is_sensitive_sink(command, agent_id=agent_id, args=args):
            return
        if not self.is_tainted(agent_id, run_id):
            return

        status = self.get_status(agent_id, run_id)
        if not status["tainted"] and run_id is not None:
            status = self.get_status(agent_id, None)

        payload = {
            "agent_id": agent_id,
            "run_id": run_id,
            "command": command,
            "sources": status.get("sources", []),
            "taint_warnings": status.get("taint_warnings", []),
        }
        _emit_bus_event(self._bus, "security.taint_blocked", agent_id, payload)
        raise ApprovalRequiredError(
            "Context tainted by untrusted content; human approval required before sensitive sink",
            details=payload,
        )

    @staticmethod
    def _serialize(key: tuple[str, str], st: _TaintState) -> dict[str, Any]:
        return {
            "agent_id": key[0],
            "run_id": None if key[1] == SESSION_RUN_KEY else key[1],
            "tainted": st.tainted,
            "sources": list(st.sources),
            "taint_warnings": list(st.taint_warnings),
            "cleared_by": st.cleared_by,
            "cleared_at": st.cleared_at,
            "updated_at": st.updated_at,
        }


class AnomalyMonitor:
    """Detects runaway tool-call loops and sudden LLM spend spikes."""

    def __init__(
        self,
        *,
        bus: Any = None,
        repeat_threshold: int = 4,
        spend_spike_usd: float = 2.0,
        spend_spike_multiplier: float = 5.0,
        spend_spike_min_usd: float = 0.5,
        halt_on_loop: bool = False,
    ) -> None:
        self._bus = bus
        self.repeat_threshold = max(2, int(repeat_threshold))
        self.spend_spike_usd = float(spend_spike_usd)
        self.spend_spike_multiplier = float(spend_spike_multiplier)
        self.spend_spike_min_usd = float(spend_spike_min_usd)
        self.halt_on_loop = bool(halt_on_loop)
        self._lock = threading.RLock()
        self._call_counts: dict[tuple[str, str], dict[str, int]] = {}
        self._spend_history: dict[tuple[str, str], list[float]] = {}

    @staticmethod
    def _key(agent_id: str, run_id: Optional[str]) -> tuple[str, str]:
        eff_agent = (agent_id or "root").strip() or "root"
        eff_run = (run_id or "").strip() or SESSION_RUN_KEY
        return (eff_agent, eff_run)

    def record_tool_call(
        self,
        agent_id: str,
        command: str,
        args: Optional[dict[str, Any]] = None,
        run_id: Optional[str] = None,
        halt_on_loop: Optional[bool] = None,
    ) -> Optional[dict[str, Any]]:
        key = self._key(agent_id, run_id)
        sig = f"{command}:{_canonical_json(args or {})}"
        with self._lock:
            counts = self._call_counts.setdefault(key, {})
            count = counts.get(sig, 0) + 1
            counts[sig] = count

        if count >= self.repeat_threshold:
            anomaly = {
                "kind": "loop_repetition",
                "agent_id": key[0],
                "run_id": None if key[1] == SESSION_RUN_KEY else key[1],
                "command": command,
                "repeat_count": count,
                "threshold": self.repeat_threshold,
            }
            _emit_bus_event(self._bus, "security.anomaly", key[0], anomaly)
            should_halt = self.halt_on_loop if halt_on_loop is None else bool(halt_on_loop)
            if should_halt:
                raise PolicyDeniedError(
                    f"Runaway loop detected: '{command}' called {count} identical times",
                    details=anomaly,
                )
            return anomaly
        return None

    def record_spend(
        self,
        agent_id: str,
        cost_usd: float,
        run_id: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        cost = float(cost_usd or 0.0)
        if cost <= 0.0:
            return None
        key = self._key(agent_id, run_id)
        with self._lock:
            hist = self._spend_history.setdefault(key, [])
            prev_avg = (sum(hist) / len(hist)) if hist else 0.0
            hist.append(cost)

        is_spike = cost >= self.spend_spike_usd or (
            len(hist) >= 2
            and prev_avg > 0.0
            and cost >= self.spend_spike_min_usd
            and cost >= prev_avg * self.spend_spike_multiplier
        )
        if is_spike:
            anomaly = {
                "kind": "spend_spike",
                "agent_id": key[0],
                "run_id": None if key[1] == SESSION_RUN_KEY else key[1],
                "cost_usd": round(cost, 8),
                "previous_avg_usd": round(prev_avg, 8),
                "total_run_usd": round(sum(hist), 8),
            }
            _emit_bus_event(self._bus, "security.anomaly", key[0], anomaly)
            return anomaly
        return None

    def reset_run(self, agent_id: str, run_id: Optional[str] = None) -> None:
        key = self._key(agent_id, run_id)
        with self._lock:
            self._call_counts.pop(key, None)
            self._spend_history.pop(key, None)


class SecurityManager:
    """Unified autonomy security facade attached to KernelContext.security."""

    def __init__(
        self,
        *,
        config: Optional[AIOSConfig] = None,
        policy: Optional[PolicyEngine] = None,
        bus: Any = None,
        repeat_threshold: int = 4,
    ) -> None:
        self.scanner = PromptInjectionScanner()
        self.taint = TaintTracker(
            config=config,
            policy=policy,
            bus=bus,
            scanner=self.scanner,
        )
        self.anomaly = AnomalyMonitor(
            bus=bus,
            repeat_threshold=repeat_threshold,
        )

    def check_sink(
        self,
        agent_id: str,
        command: str,
        args: Optional[dict[str, Any]] = None,
        run_id: Optional[str] = None,
    ) -> None:
        self.taint.check_sink(agent_id=agent_id, command=command, args=args, run_id=run_id)

    def record_tool_output(
        self,
        agent_id: str,
        command: str,
        result: Any,
        run_id: Optional[str] = None,
    ) -> dict[str, Any]:
        return self.taint.record_tool_output(
            agent_id=agent_id,
            command=command,
            result=result,
            run_id=run_id,
        )

    def record_tool_call(
        self,
        agent_id: str,
        command: str,
        args: Optional[dict[str, Any]] = None,
        run_id: Optional[str] = None,
        halt_on_loop: Optional[bool] = None,
    ) -> Optional[dict[str, Any]]:
        return self.anomaly.record_tool_call(
            agent_id=agent_id,
            command=command,
            args=args,
            run_id=run_id,
            halt_on_loop=halt_on_loop,
        )

    def record_spend(
        self,
        agent_id: str,
        cost_usd: float,
        run_id: Optional[str] = None,
    ) -> Optional[dict[str, Any]]:
        return self.anomaly.record_spend(agent_id=agent_id, cost_usd=cost_usd, run_id=run_id)

    def is_tainted(self, agent_id: str, run_id: Optional[str] = None) -> bool:
        return self.taint.is_tainted(agent_id=agent_id, run_id=run_id)

    def get_taint_status(self, agent_id: str, run_id: Optional[str] = None) -> dict[str, Any]:
        return self.taint.get_status(agent_id=agent_id, run_id=run_id)

    def clear_taint(
        self,
        agent_id: str,
        run_id: Optional[str] = None,
        cleared_by: str = "root",
        reason: str = "",
    ) -> dict[str, Any]:
        return self.taint.clear(
            agent_id=agent_id,
            run_id=run_id,
            cleared_by=cleared_by,
            reason=reason,
        )

    def scan(self, text: str) -> dict[str, Any]:
        return self.scanner.scan(text)


# ---------------------------------------------------------------------------
# Kernel Command Registration
# ---------------------------------------------------------------------------


class SecurityTaintStatusArgs(BaseModel):
    agent_id: Optional[str] = None
    run_id: Optional[str] = None


class SecurityTaintClearArgs(BaseModel):
    agent_id: str
    run_id: Optional[str] = None
    reason: str = ""


class SecurityScanArgs(BaseModel):
    text: str


class SecurityBackupArgs(BaseModel):
    output_path: str
    passphrase: str


class SecurityRestoreArgs(BaseModel):
    backup_path: str
    target_home_dir: str
    passphrase: str
    force: bool = False


def _require_security(ctx: KernelContext) -> SecurityManager:
    sec = getattr(ctx, "security", None)
    if sec is None:
        raise UsageError("Security manager is not available in this kernel context.")
    return sec


def _handle_taint_status(ctx: KernelContext, args: SecurityTaintStatusArgs) -> dict[str, Any]:
    sec = _require_security(ctx)
    target_agent = args.agent_id or getattr(ctx, "agent_id", "root")
    return sec.get_taint_status(agent_id=target_agent, run_id=args.run_id)


def _handle_taint_clear(ctx: KernelContext, args: SecurityTaintClearArgs) -> dict[str, Any]:
    caller = getattr(ctx, "agent_id", "root")
    if caller != "root":
        raise PolicyDeniedError(
            "Only 'root' is permitted to clear security taint state.",
            details={"caller": caller, "target_agent": args.agent_id},
        )
    sec = _require_security(ctx)
    return sec.clear_taint(
        agent_id=args.agent_id,
        run_id=args.run_id,
        cleared_by=caller,
        reason=args.reason,
    )


def _handle_security_scan(ctx: KernelContext, args: SecurityScanArgs) -> dict[str, Any]:
    sec = _require_security(ctx)
    return sec.scan(args.text)


def _handle_security_backup(ctx: KernelContext, args: SecurityBackupArgs) -> dict[str, Any]:
    caller = getattr(ctx, "agent_id", "root")
    if caller != "root":
        raise PolicyDeniedError(
            "Only 'root' is permitted to create encrypted backups.",
            details={"caller": caller},
        )
    return create_encrypted_backup(
        config=ctx.config,
        output_path=args.output_path,
        passphrase=args.passphrase,
    )


def _handle_security_restore(ctx: KernelContext, args: SecurityRestoreArgs) -> dict[str, Any]:
    caller = getattr(ctx, "agent_id", "root")
    if caller != "root":
        raise PolicyDeniedError(
            "Only 'root' is permitted to restore encrypted backups.",
            details={"caller": caller},
        )
    try:
        return restore_encrypted_backup(
            backup_path=args.backup_path,
            target_home_dir=args.target_home_dir,
            passphrase=args.passphrase,
            force=args.force,
        )
    except InvalidTag as exc:
        raise PolicyDeniedError(
            "Failed to decrypt backup archive (invalid passphrase or tampered data).",
            details={"backup_path": args.backup_path},
        ) from exc


def register_security_commands(registry: CommandRegistry) -> None:
    specs = [
        CommandSpec(
            name="security.taint.status",
            description="Inspect prompt-injection taint status for an agent or run.",
            args_model=SecurityTaintStatusArgs,
            required_capability="security.read",
            read_only=True,
            handler=_handle_taint_status,
        ),
        CommandSpec(
            name="security.taint.clear",
            description="Clear taint status for an agent or run after human approval (root only).",
            args_model=SecurityTaintClearArgs,
            required_capability="security.admin",
            handler=_handle_taint_clear,
        ),
        CommandSpec(
            name="security.scan",
            description="Scan text for heuristic prompt-injection patterns.",
            args_model=SecurityScanArgs,
            required_capability=None,
            read_only=True,
            handler=_handle_security_scan,
        ),
        CommandSpec(
            name="security.backup",
            description="Create an AES-256-GCM + scrypt encrypted backup of AIOS state.",
            args_model=SecurityBackupArgs,
            required_capability="security.admin",
            redact_fields={"passphrase"},
            handler=_handle_security_backup,
        ),
        CommandSpec(
            name="security.restore",
            description="Decrypt and safely restore an encrypted AIOS backup archive.",
            args_model=SecurityRestoreArgs,
            required_capability="security.admin",
            redact_fields={"passphrase"},
            handler=_handle_security_restore,
        ),
    ]
    for spec in specs:
        if registry.get(spec.name) is None:
            registry.register(spec)
