from __future__ import annotations

import json
import os
import re
import unittest
from typing import Any
from unittest.mock import patch

from aios.core.formatting import (
    _short_hash,
    _strip_ansi,
    _supports_color,
    _truncate,
    format_json,
    format_ndjson,
    format_result,
    format_table,
)
from aios.core.models import CommandError, CommandResult

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
RAW_JSON_LINE_RE = re.compile(r"^\s*\{.*\}\s*$")


def _mk_result(command: str, data: Any, *, ok: bool = True, exit_code: int = 0) -> CommandResult:
    return CommandResult(
        ok=ok,
        command=command,
        exit_code=exit_code,
        agent_id="root",
        duration_ms=4.2,
        data=data,
    )


class FormattingEngineTests(unittest.TestCase):
    def setUp(self) -> None:
        self._env_patch = patch.dict(
            os.environ,
            {"NO_COLOR": "1", "AIOS_NO_COLOR": "", "FORCE_COLOR": ""},
            clear=False,
        )
        self._env_patch.start()

    def tearDown(self) -> None:
        self._env_patch.stop()

    def _assert_no_raw_json_lines(self, rendered: str, label: str) -> None:
        for line in rendered.splitlines():
            clean = _strip_ansi(line)
            self.assertFalse(
                RAW_JSON_LINE_RE.match(clean),
                f"{label} emitted raw JSON line: {clean!r}",
            )
            self.assertNotIn('": ', clean, f"{label} appears to contain raw JSON: {clean!r}")

    def test_public_helpers(self) -> None:
        j = format_json({"a": 1, "b": "x"})
        self.assertEqual(json.loads(j), {"a": 1, "b": "x"})

        nd = format_ndjson([{"id": 1}, {"id": 2}])
        self.assertEqual([json.loads(line) for line in nd.splitlines()], [{"id": 1}, {"id": 2}])

        tbl = format_table(["COL A", "COL B"], [["alpha", 1], ["beta", 22]])
        lines = tbl.splitlines()
        self.assertEqual(len(lines), 4)
        self.assertIn("COL A", lines[0])
        self.assertIn("alpha", lines[2])
        self.assertEqual(format_table(["A"], []), "(empty)")

        self.assertEqual(_truncate("hello world", 8), "hello...")
        self.assertEqual(_short_hash("0x1234567890abcdef1234567890abcdef12345678"), "0x123456...5678")

    def test_color_env_precedence_and_ansi_alignment(self) -> None:
        with patch.dict(os.environ, {"NO_COLOR": "1", "FORCE_COLOR": "1"}, clear=False):
            self.assertFalse(_supports_color())
            res = _mk_result(
                "system.doctor",
                {"ok": True, "checks": [{"name": "db", "ok": True, "detail": "ready"}]},
            )
            out = format_result(res)
            self.assertIsNone(ANSI_RE.search(out))

        with patch.dict(os.environ, {"NO_COLOR": "", "AIOS_NO_COLOR": "1", "FORCE_COLOR": "1"}, clear=False):
            self.assertFalse(_supports_color())

        with patch.dict(os.environ, {"NO_COLOR": "", "AIOS_NO_COLOR": "", "FORCE_COLOR": "1"}, clear=False):
            self.assertTrue(_supports_color())
            res = _mk_result(
                "agent.list",
                {
                    "agents": [
                        {
                            "agent_id": "root",
                            "name": "Root Operator",
                            "role": "system",
                            "status": "active",
                            "pid": 1001,
                            "last_heartbeat": "2026-11-26T10:00:00+00:00",
                        },
                        {
                            "agent_id": "worker-1",
                            "name": "Worker One",
                            "role": "worker",
                            "status": "failed",
                            "pid": 2002,
                            "last_heartbeat": "2026-11-26T10:01:00+00:00",
                        },
                    ]
                },
            )
            colored = format_result(res)
            self.assertIsNotNone(ANSI_RE.search(colored))
            # Verify columns stay aligned when ANSI codes are stripped
            plain_lines = [_strip_ansi(line) for line in colored.splitlines()]
            self.assertEqual(plain_lines[0].index("STATUS"), plain_lines[2].index("active"))
            self.assertEqual(plain_lines[0].index("STATUS"), plain_lines[3].index("failed"))

    def test_all_dedicated_formatters_human_and_json(self) -> None:
        samples: list[tuple[str, Any, list[str]]] = [
            (
                "system.status",
                {
                    "version": "2.0.0",
                    "home_dir": "/tmp/aios",
                    "db_path": "/tmp/aios/aios.db",
                    "agents_total": 3,
                    "agents_active": 2,
                    "commands_registered": 117,
                    "subsystems": {"memory": True, "bus": True, "browser": False},
                },
                ["v2.0.0", "memory [ok]", "browser [off]"],
            ),
            (
                "system.doctor",
                {
                    "ok": False,
                    "checks": [
                        {"name": "sqlite_store", "ok": True, "detail": "ok"},
                        {"name": "browser", "ok": False, "detail": "missing"},
                    ],
                },
                ["[PASS] sqlite_store", "[FAIL] browser", "Overall: FAILED"],
            ),
            (
                "agent.list",
                {
                    "agents": [
                        {
                            "agent_id": "root",
                            "name": "Root Operator",
                            "role": "system",
                            "status": "active",
                            "pid": 42,
                            "last_heartbeat": "2026-11-26T10:03:40+00:00",
                        }
                    ]
                },
                ["AGENT ID", "NAME", "ROLE", "STATUS", "PID", "HEARTBEAT", "root", "42"],
            ),
            (
                "agent.get",
                {
                    "agent_id": "worker-a",
                    "name": "Worker A",
                    "role": "worker",
                    "status": "active",
                    "pid": 99,
                    "last_heartbeat": "2026-11-26T10:03:40+00:00",
                },
                ["AGENT ID", "worker-a", "Worker A"],
            ),
            (
                "agent.tree",
                {
                    "tree": [
                        {
                            "agent_id": "root",
                            "role": "system",
                            "status": "active",
                            "pid": 100,
                            "process_alive": True,
                            "children": [
                                {
                                    "agent_id": "child-1",
                                    "role": "worker",
                                    "status": "active",
                                    "pid": 101,
                                    "process_alive": True,
                                    "children": [],
                                },
                                {
                                    "agent_id": "child-2",
                                    "role": "worker",
                                    "status": "dead",
                                    "pid": 102,
                                    "process_alive": False,
                                    "children": [],
                                },
                            ],
                        }
                    ]
                },
                ["└── root", "├── child-1", "└── child-2", "pid=101", "alive=alive"],
            ),
            (
                "agent.token.list",
                {
                    "tokens": [
                        {
                            "token_id": "tok_4e94267a74159999",
                            "agent_id": "root",
                            "scopes": ["memory.read", "bus.write"],
                            "expires_at": "2026-12-01T00:00:00+00:00",
                            "revoked_at": None,
                        },
                        {
                            "token_id": "tok_revoked00001111",
                            "agent_id": "worker",
                            "scopes": ["*"],
                            "expires_at": None,
                            "revoked_at": "2026-11-26T09:00:00+00:00",
                        },
                    ]
                },
                ["TOKEN ID", "AGENT", "SCOPES", "EXPIRES", "STATUS", "active", "revoked"],
            ),
            (
                "policy.get",
                {
                    "agent_id": "root",
                    "capabilities": ["*"],
                    "allowed_domains": ["example.com"],
                    "denied_domains": ["169.254.169.254"],
                    "allowed_memory_namespaces": ["*"],
                    "allowed_bus_topics": ["demo.*"],
                    "wallet": {"allowed_chains": ["sim-eth"], "max_tx_eth": 10},
                },
                ["Capabilities", "Domains", "Memory/Bus ACLs", "Wallet Limits", "example.com"],
            ),
            (
                "policy.audit",
                {
                    "entries": [
                        {
                            "id": 7,
                            "timestamp": "2026-11-26T10:03:40.123+00:00",
                            "agent_id": "root",
                            "command": "memory.set",
                            "exit_code": 0,
                            "duration_ms": 1.45,
                            "entry_hash": "ecd95d81bd188773e522e876be5bad1a044e5dba4ee09a9",
                        }
                    ]
                },
                ["ID", "TIME", "AGENT", "COMMAND", "EXIT", "MS", "HASH", "memory.set", "1.4"],
            ),
            (
                "policy.audit.verify",
                {"valid": True, "checked": 42},
                ["[VALID]", "42 entries verified (chain intact)"],
            ),
            (
                "memory.list",
                [
                    {
                        "namespace": "default",
                        "key": "prefs",
                        "value": {"theme": "dark", "retry": 3},
                        "agent_id": "root",
                        "updated_at": "2026-11-26T10:03:40+00:00",
                    }
                ],
                ["NAMESPACE", "KEY", "VALUE", "AGENT", "UPDATED", "theme=dark"],
            ),
            (
                "memory.episode.list",
                [
                    {
                        "id": 1,
                        "kind": "note",
                        "agent_id": "root",
                        "tags": ["ops", "deploy"],
                        "summary": "Deployed release 2.0 to staging",
                        "created_at": "2026-11-26T10:03:40+00:00",
                    }
                ],
                ["ID", "KIND", "AGENT", "TAGS", "SUMMARY", "CREATED", "ops, deploy"],
            ),
            (
                "memory.recall",
                {
                    "query": "staging deploy",
                    "count": 1,
                    "results": [
                        {
                            "type": "episode",
                            "score": 0.0328,
                            "bm25_rank": 1,
                            "vector_rank": 1,
                            "vector_similarity": 0.84,
                            "item": {
                                "id": 1,
                                "summary": "Deployed release 2.0 to staging",
                                "tags": ["deploy"],
                            },
                        }
                    ],
                },
                ["#1", "score=0.0328", "[episode]", "bm25=#1", "vec=#1", "sim=0.84", "Deployed release 2.0"],
            ),
            (
                "bus.history",
                [
                    {
                        "id": 11,
                        "topic": "job.submitted",
                        "agent_id": "root",
                        "payload": {"job_id": "job_abc", "command": "system.version"},
                        "timestamp": "2026-11-26T10:03:40+00:00",
                    }
                ],
                ["ID", "TOPIC", "AGENT", "PAYLOAD", "TIME", "job_id=job_abc", "command=system.version"],
            ),
            (
                "plugin.list",
                [
                    {
                        "name": "http_fetch",
                        "version": "0.2.0",
                        "builtin": True,
                        "enabled": True,
                        "sandboxed": False,
                        "description": "Policy-guarded HTTP fetch plugin",
                    }
                ],
                ["NAME", "VERSION", "MODE", "ENABLED", "DESCRIPTION", "builtin", "enabled"],
            ),
            (
                "wallet.account.list",
                {
                    "accounts": [
                        {
                            "name": "treasury",
                            "chain_type": "eth",
                            "address": "0x1234567890abcdef1234567890abcdef12345678",
                            "owner_agent": "root",
                            "derivation_path": "m/44'/60'/0'/0/0",
                        }
                    ]
                },
                ["NAME", "CHAIN", "ADDRESS", "OWNER", "HD PATH", "treasury", "m/44'/60'/0'/0/0"],
            ),
            (
                "wallet.balance",
                {
                    "chain": "sim-eth",
                    "address": "0x1234567890abcdef1234567890abcdef12345678",
                    "balance_base": "5000000000000000000",
                    "balance_human": "5.0",
                    "symbol": "SIM-ETH",
                    "decimals": 18,
                    "nonce": 1,
                },
                ["5.0 SIM-ETH", "nonce=1", "0x12345678...345678"],
            ),
            (
                "wallet.history",
                {
                    "transactions": [
                        {
                            "tx_hash": "0xabcdef1234567890abcdef1234567890abcdef12",
                            "chain": "sim-eth",
                            "from_addr": "0x1111111111111111111111111111111111111111",
                            "to_addr": "0x2222222222222222222222222222222222222222",
                            "amount_base": "1000000000000000000",
                            "amount_human": "1.0 ETH",
                            "status": "confirmed",
                            "memo": "bounty",
                            "created_at": "2026-11-26T10:03:40+00:00",
                        }
                    ]
                },
                ["TX", "CHAIN", "FROM -> TO", "AMOUNT", "STATUS", "MEMO", "TIME", "1.0 ETH", "bounty"],
            ),
            (
                "wallet.approval.list",
                {
                    "approvals": [
                        {
                            "approval_id": "apr_000111222333",
                            "agent_id": "worker",
                            "chain": "sim-eth",
                            "amount_base": "2500000000000000000",
                            "amount_human": "2.5 ETH",
                            "to_addr": "0x2222222222222222222222222222222222222222",
                            "status": "pending",
                            "decided_by": None,
                        },
                        {
                            "approval_id": "apr_999888777666",
                            "agent_id": "worker",
                            "chain": "sim-eth",
                            "amount_base": "500000",
                            "amount_human": None,
                            "to_addr": "0x3333333333333333333333333333333333333333",
                            "status": "approved",
                            "decided_by": "root",
                        },
                    ]
                },
                ["APPROVAL ID", "AGENT", "CHAIN", "AMOUNT", "TO", "STATUS", "DECIDED BY", "2.5 ETH", "500000"],
            ),
            (
                "wallet.escrow.list",
                {
                    "escrows": [
                        {
                            "escrow_id": "esc_1234567890ab",
                            "chain": "sim-eth",
                            "depositor": "0x1111111111111111111111111111111111111111",
                            "beneficiary": "0x2222222222222222222222222222222222222222",
                            "amount_base": "100",
                            "amount_human": "10.0 ETH",
                            "status": "funded",
                        }
                    ]
                },
                ["ESCROW ID", "CHAIN", "AMOUNT", "STATUS", "DEPOSITOR -> BENEFICIARY", "10.0 ETH"],
            ),
            (
                "job.list",
                {
                    "jobs": [
                        {
                            "job_id": "job_d8b7fa87b74c",
                            "command": "system.version",
                            "agent_id": "root",
                            "status": "queued",
                            "attempt": 0,
                            "max_attempts": 3,
                            "priority": 5,
                            "updated_at": "2026-11-26T10:03:40+00:00",
                        }
                    ]
                },
                ["JOB ID", "COMMAND", "AGENT", "STATUS", "ATTEMPT", "PRIORITY", "UPDATED", "0/3"],
            ),
            (
                "timer.list",
                {
                    "timers": [
                        {
                            "timer_id": "tmr_1234567890ab",
                            "name": "heartbeat",
                            "interval_s": 300.0,
                            "command": "system.status",
                            "enabled": True,
                            "last_run_at": "2026-11-26T10:00:00+00:00",
                        }
                    ]
                },
                ["TIMER ID", "NAME", "EVERY", "COMMAND", "ENABLED", "LAST RUN", "5m"],
            ),
            (
                "workflow.list",
                {
                    "workflows": [
                        {
                            "run_id": "wf_abcdef123456",
                            "name": "nightly",
                            "agent_id": "root",
                            "status": "completed",
                            "dag": {"steps": [{"id": "s1", "command": "system.version"}]},
                            "results": {"s1": {"ok": True}},
                            "updated_at": "2026-11-26T10:03:40+00:00",
                        }
                    ]
                },
                ["RUN ID", "NAME", "AGENT", "STATUS", "STEPS", "UPDATED", "nightly", "completed"],
            ),
            (
                "workflow.get",
                {
                    "run_id": "wf_abcdef123456",
                    "name": "nightly",
                    "agent_id": "root",
                    "status": "completed",
                    "dag": {"steps": [{"id": "s1", "command": "system.version"}]},
                    "results": {"s1": {"ok": True, "data": {"version": "2.0.0"}}},
                },
                ["Workflow: nightly", "STEP", "COMMAND", "STATUS", "s1", "version=2.0.0"],
            ),
            (
                "trace.list",
                {
                    "traces": [
                        {
                            "trace_id": "tr_7f43618a63b7",
                            "root_command": "workflow.run",
                            "agent_id": "root",
                            "span_count": 4,
                            "total_duration_ms": 18.7,
                            "ok": True,
                            "started_at": "2026-11-26T10:03:41+00:00",
                        }
                    ]
                },
                ["TRACE ID", "ROOT COMMAND", "AGENT", "SPANS", "TOTAL MS", "STATUS", "STARTED", "18.7"],
            ),
            (
                "trace.tree",
                {
                    "trace_id": "tr_9042906cbcfe",
                    "span_count": 2,
                    "total_duration_ms": 12.4,
                    "roots": [
                        {
                            "span_id": "sp_root",
                            "agent_id": "root",
                            "command": "workflow.run",
                            "ok": True,
                            "exit_code": 0,
                            "duration_ms": 12.4,
                            "children": [
                                {
                                    "span_id": "sp_child",
                                    "agent_id": "root",
                                    "command": "memory.set",
                                    "ok": True,
                                    "exit_code": 0,
                                    "duration_ms": 6.2,
                                    "children": [],
                                }
                            ],
                        }
                    ],
                },
                ["Trace: tr_9042906cbcfe", "└── workflow.run", "└── memory.set", "12.4ms", "exit=0", "█"],
            ),
            (
                "trace.replay",
                {
                    "trace_id": "tr_orig",
                    "replay_trace_id": "tr_rep",
                    "dry_run": True,
                    "all_matched": True,
                    "steps": [
                        {
                            "span_id": "sp_141e07cad8b1",
                            "command": "system.status",
                            "original_exit_code": 0,
                            "replayed_exit_code": 0,
                            "matched": True,
                        }
                    ],
                },
                ["Replay: tr_orig -> tr_rep", "SPAN", "COMMAND", "ORIG", "REPLAY", "MATCH", "match"],
            ),
            (
                "browser.console",
                {
                    "session_id": "default",
                    "tab_id": "tab_1",
                    "entries": [
                        {
                            "type": "warning",
                            "text": "Deprecated API usage",
                            "timestamp": "2026-11-26T10:03:40+00:00",
                        }
                    ],
                },
                ["TYPE", "TIME", "MESSAGE", "warning", "Deprecated API usage"],
            ),
            (
                "browser.network",
                {
                    "session_id": "default",
                    "tab_id": "tab_1",
                    "entries": [
                        {
                            "method": "GET",
                            "status": 200,
                            "resource_type": "document",
                            "url": "https://example.com/index.html",
                            "blocked": False,
                        },
                        {
                            "method": "POST",
                            "status": None,
                            "resource_type": "xhr",
                            "url": "http://169.254.169.254/latest",
                            "blocked": True,
                            "failure_text": "policy denied",
                        },
                    ],
                },
                ["METHOD", "STATUS", "TYPE", "URL", "NOTE", "200", "blocked", "policy denied"],
            ),
            (
                "browser.sessions",
                {
                    "sessions": [
                        {"session_id": "default", "tabs": [{"tab_id": "t1"}], "active_tab_id": "t1"}
                    ]
                },
                ["SESSION ID", "TABS", "ACTIVE TAB", "default", "t1"],
            ),
            (
                "browser.tabs",
                {
                    "tabs": [
                        {
                            "tab_id": "t1",
                            "active": True,
                            "title": "Example Domain",
                            "url": "https://example.com",
                        }
                    ]
                },
                ["TAB ID", "ACTIVE", "TITLE", "URL", "Example Domain"],
            ),
            (
                "browser.downloads",
                {
                    "downloads": [
                        {
                            "download_id": "dl_1234567890ab",
                            "suggested_filename": "report.pdf",
                            "size_bytes": 2048,
                            "sha256": "abcdef0123456789abcdef0123456789",
                            "saved_path": "/tmp/report.pdf",
                            "timestamp": "2026-11-26T10:03:40+00:00",
                        }
                    ]
                },
                ["DOWNLOAD ID", "FILENAME", "SIZE", "SHA256", "PATH", "TIME", "report.pdf", "2.0KB"],
            ),
            (
                "provider.presets",
                {
                    "presets": [
                        {
                            "preset_id": "openai-gpt4",
                            "kind": "openai_compat",
                            "local": False,
                            "requires_key": True,
                            "base_url": "https://api.openai.com/v1",
                        }
                    ]
                },
                ["ID", "KIND", "LOCAL", "REQUIRES KEY", "BASE URL", "openai-gpt4"],
            ),
            (
                "provider.list",
                {
                    "providers": [
                        {
                            "provider_id": "my-openai",
                            "name": "My OpenAI",
                            "kind": "openai_compat",
                            "enabled": True,
                            "key_hint": "sk-1234",
                            "last_ok_at": "2026-11-26T10:03:40+00:00",
                        }
                    ]
                },
                ["ID", "NAME", "KIND", "ENABLED", "KEY HINT", "LAST OK", "my-openai", "sk-1234"],
            ),
            (
                "model.list",
                {
                    "models": [
                        {
                            "provider_id": "openai",
                            "model_id": "gpt-4o",
                            "context_window": 128000,
                            "tools": True,
                            "vision": True,
                            "price_in": 5.0,
                            "price_out": 15.0,
                        }
                    ]
                },
                ["PROVIDER", "MODEL", "CONTEXT", "TOOLS", "VISION", "PRICE IN/OUT", "gpt-4o", "128,000", "$5.00/$15.00"],
            ),
            (
                "usage.get",
                {
                    "usage": [
                        {
                            "group": "gpt-4o",
                            "calls": 12,
                            "tokens_in": 4500,
                            "tokens_out": 1200,
                            "cost_usd": 0.045,
                            "avg_latency_ms": 320.5,
                        }
                    ]
                },
                ["GROUP", "CALLS", "TOKENS IN", "TOKENS OUT", "COST USD", "AVG LATENCY", "gpt-4o", "4,500", "$0.0450", "320.5ms"],
            ),
            (
                "budget.show",
                {
                    "budgets": [
                        {
                            "scope": "global",
                            "max_usd_day": 10.0,
                            "max_usd_total": 100.0,
                            "max_tok_day": 500000,
                            "hard_stop": True,
                        }
                    ]
                },
                ["SCOPE", "MAX USD/DAY", "MAX USD/TOTAL", "MAX TOK/DAY", "HARD STOP", "$10.00", "$100.00", "500,000"],
            ),
            (
                "route.show",
                {
                    "routes": [
                        {
                            "agent_id": "root",
                            "default_model": "gpt-4o",
                            "local_only": False,
                            "tiers": {"fast": "gpt-4o-mini", "powerful": "gpt-4o"},
                            "fallback_chain": ["claude-3-5-sonnet"],
                        }
                    ]
                },
                ["AGENT", "DEFAULT MODEL", "LOCAL ONLY", "TIERS", "FALLBACK CHAIN", "gpt-4o", "claude-3-5-sonnet"],
            ),
            (
                "runtime.runs.list",
                {
                    "runs": [
                        {
                            "run_id": "run_abcdef123456",
                            "agent_id": "root",
                            "status": "completed",
                            "steps": 4,
                            "tokens": 2500,
                            "cost_usd": 0.025,
                            "goal": "Refactor codebase",
                        }
                    ]
                },
                ["RUN ID", "AGENT", "STATUS", "STEPS", "TOKENS", "COST USD", "GOAL", "Refactor codebase"],
            ),
            (
                "runtime.run",
                {
                    "status": "completed",
                    "model": "gpt-4o",
                    "steps": 3,
                    "tokens": 1500,
                    "cost_usd": 0.015,
                    "duration_ms": 1240.0,
                    "answer": "All tasks successfully completed.",
                },
                ["Run Summary", "Status:", "Model:", "Steps:", "Tokens:", "Cost:", "Answer:", "All tasks successfully completed."],
            ),
            (
                "custom.list_of_dicts",
                [
                    {"id": 1, "name": "alpha", "meta": {"x": 10, "y": 20}},
                    {"id": 2, "name": "beta", "meta": {"x": 30, "y": 40}},
                ],
                ["ID", "NAME", "META", "alpha", "x=10 y=20"],
            ),
        ]

        for cmd, payload, expected_snippets in samples:
            with self.subTest(command=cmd):
                res = _mk_result(cmd, payload)
                human = format_result(res, as_json=False, quiet=False)
                self._assert_no_raw_json_lines(human, cmd)
                self.assertIsNone(ANSI_RE.search(human), f"{cmd} leaked ANSI under NO_COLOR=1")
                for snippet in expected_snippets:
                    self.assertIn(snippet, human, f"{cmd} missing {snippet!r} in:\n{human}")

                # Verify --json contract remains valid JSON
                as_json_out = format_result(res, as_json=True, quiet=False)
                parsed = json.loads(as_json_out)
                self.assertEqual(parsed["command"], cmd)
                self.assertTrue(parsed["ok"])

    def test_audit_verify_broken_and_browser_a11y_color(self) -> None:
        broken = _mk_result("policy.audit.verify", {"valid": False, "checked": 5, "broken_at_id": 3})
        out = format_result(broken)
        self.assertIn("[BROKEN]", out)
        self.assertIn("broken at entry 3", out)

        a11y_res = _mk_result(
            "browser.a11y",
            {
                "tree_text": "- button \"Submit\" [ref=@e1]\n- link \"Docs\" [ref=@e2]",
                "diff_text": "+ button \"Save\" [ref=@e3]\n~ link \"Docs\" [ref=@e2]\n- button \"Old\" [ref=@e1]",
            },
        )
        with patch.dict(os.environ, {"NO_COLOR": "", "AIOS_NO_COLOR": "", "FORCE_COLOR": "1"}, clear=False):
            colored = format_result(a11y_res)
            self.assertIsNotNone(ANSI_RE.search(colored))
            self.assertIn("+ button", _strip_ansi(colored))
            self.assertIn("@e3", _strip_ansi(colored))

        # Quiet mode preserves exact tree_text contract
        self.assertEqual(
            format_result(a11y_res, quiet=True),
            '- button "Submit" [ref=@e1]\n- link "Docs" [ref=@e2]',
        )

    def test_quiet_and_error_contracts(self) -> None:
        self.assertEqual(format_result(_mk_result("system.version", {"version": "2.0.0"}), quiet=True), "2.0.0")
        self.assertEqual(format_result(_mk_result("noop", None), quiet=True), "")
        self.assertEqual(
            format_result(
                _mk_result("browser.extract", {"mode": "markdown", "content": "# Hello"}),
                quiet=False,
            ),
            "# Hello",
        )
        err_res = CommandResult(
            ok=False,
            command="wallet.send",
            exit_code=3,
            agent_id="worker",
            duration_ms=1.0,
            error=CommandError(code="POLICY_DENIED", message="limit exceeded", details={"max": 10}),
        )
        err_out = format_result(err_res)
        self.assertIn("Error [POLICY_DENIED]: limit exceeded", err_out)
        self.assertIn("max=10", err_out)
        self._assert_no_raw_json_lines(err_out, "error")


if __name__ == "__main__":
    unittest.main()
