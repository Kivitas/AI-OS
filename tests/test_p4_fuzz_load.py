"""Phase P4 deterministic fuzz tests and SQLite/Kernel concurrency load tests."""

from __future__ import annotations

import ipaddress
import os
import random
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import patch

from aios.box.network import (
    BoxEgressGuard,
    _is_non_canonical_ip_literal,
    _normalize_host,
    _parse_ip,
    _validate_allowlist_entry,
    ensure_egress_schema,
    generate_firewall_rules,
)
from aios.brain.parser import (
    chunk_markdown,
    extract_tags,
    extract_wikilinks,
    parse_frontmatter,
    parse_markdown,
    serialize_note,
    slugify,
)
from aios.core.config import AIOSConfig
from aios.core.errors import AIOSError, PolicyDeniedError, UsageError
from aios.core.formatting import (
    _COMMAND_FORMATTERS,
    _strip_ansi,
    _truncate,
    format_json,
    format_ndjson,
    format_result,
    format_table,
)
from aios.core.models import CommandResult
from aios.kernel.context import build_kernel
from aios.kernel.dispatcher import CommandDispatcher
from aios.kernel.network_guard import (
    _format_host_header,
    _is_cloud_metadata_or_link_local,
    _is_disallowed_private_ip,
    _normalize_ip,
    validate_url_and_resolve,
)

FUZZ_SEED = 20260405

_ADVERSARIAL_STRINGS: list[str] = [
    "",
    " ",
    "\x00",
    "abc\x00def\x00ghi",
    "\r\n\t\x0b\x0c\x1b[31mred\x1b[0m",
    "🔥🚀\u202eRTL\u200bZWSP\ufeffBOM\u0301combining",
    "---" * 500,
    "[[" * 1000 + "]]" * 1000,
    "[[" + "a|" * 1000 + "]]",
    "```python\n" * 500,
    "#" * 2000 + "tag",
    "a: " + "[" * 200 + "]" * 200,
    "a: " + "{" * 200 + "}" * 200,
    "--- \n" + "key: val\n" * 300 + "---\nbody",
    "---\n" + "  - item\n" * 300,
    "\x1b[" * 2000 + "m",
    "@e" + "9" * 1000,
    "a." * 500 + "com",
    "*." * 300 + "example.com",
    "http://" + "a" * 2000 + ".example.com:8080/path?q=" + "x" * 2000,
    "http://user:pass@[::ffff:127.0.0.1]:80/a\x00b",
    "http://169.254.169.254/latest/meta-data/",
    "http://0x7f000001/",
    "http://0177.0.0.1/",
    "http://2130706433/",
    "http://[::1]:8080/",
    "http://[fe80::1%25eth0]/",
    "javascript:alert(1)",
    "file:///etc/passwd",
    "gopher://127.0.0.1:6379/_INFO",
    "https://example.com\r\nX-Injected: yes",
    "https://bücher.example.com/путь/日本語",
    "[" * 500 + "::1" + "]" * 500,
    "%" * 500,
    ":" * 500,
]


def _gen_random_strings(rng: random.Random, count: int = 80, max_len: int = 256) -> list[str]:
    alphabet = (
        "abcdefghijklmnopqrstuvwxyz0123456789.-_:/?#[]@!$&'()*+,;=%\\"
        "\x00\x01\x07\x08\t\n\r\x1b\"'`{}<>|~^ \u00e9\u202e\u2603\U0001f680"
    )
    out: list[str] = []
    for _ in range(count):
        n = rng.randint(0, max_len)
        out.append("".join(rng.choice(alphabet) for _ in range(n)))
    return out


class _AllowAllPolicyStub:
    """Minimal policy stub for offline network_guard fuzzing."""

    def authorize(self, agent_id: str, capability: str, resource: str = "") -> None:
        return None

    def get_policy(self, agent_id: str) -> dict[str, Any]:
        return {"network_allow_private": False}


class TestP4FuzzAndLoad(unittest.TestCase):
    """Deterministic fuzzing (fast, fixed seed) + 20-thread concurrency load test."""

    def test_fuzz_brain_parser(self) -> None:
        rng = random.Random(FUZZ_SEED)
        samples = list(_ADVERSARIAL_STRINGS) + _gen_random_strings(rng, count=100, max_len=320)
        # Also craft frontmatter-wrapped random samples
        for s in samples[:30]:
            samples.append(f"---\n{s}\n---\n{s}")

        t0 = time.monotonic()
        for idx, text in enumerate(samples):
            parsed = parse_markdown(text, filename_stem=f"fuzz_{idx}")
            self.assertIsInstance(parsed.title, str)
            self.assertIsInstance(parsed.frontmatter, dict)
            self.assertIsInstance(parsed.wikilinks, list)
            self.assertIsInstance(parsed.tags, list)
            self.assertIsInstance(parsed.chunks, list)

            fm, body = parse_frontmatter(text)
            self.assertIsInstance(fm, dict)
            self.assertIsInstance(body, str)

            _ = extract_wikilinks(text)
            _ = extract_tags(text, fm)
            _ = chunk_markdown(text, title=parsed.title, max_chunk_chars=256, overlap_chars=32)
            _ = slugify(text)
            _ = serialize_note(fm, body[:200])

        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 4.0, f"brain parser fuzz took too long: {elapsed:.2f}s")

    def test_fuzz_box_network_and_ip_parsing(self) -> None:
        rng = random.Random(FUZZ_SEED + 1)
        host_samples = list(_ADVERSARIAL_STRINGS) + [
            "127.0.0.1",
            "0.0.0.0",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "169.254.169.254",
            "10.0.0.1",
            "192.168.1.1",
            "172.16.0.1",
            "0177.0.0.1",
            "0x7f.0.0.1",
            "0x7f000001",
            "2130706433",
            "127.1",
            "2002:7f00:0001::1",
            "64:ff9b::127.0.0.1",
            "fe80::1%eth0",
            "metadata.google.internal",
            "localhost",
            "foo.localhost",
            "*.example.com",
            "api.example.com",
        ] + _gen_random_strings(rng, count=100, max_len=160)

        conn = sqlite3.connect(":memory:")
        ensure_egress_schema(conn)
        guard = BoxEgressGuard(conn)

        t0 = time.monotonic()
        for raw in host_samples:
            norm = _normalize_host(raw)
            self.assertIsInstance(norm, str)
            _ = _parse_ip(raw)
            _ = _is_non_canonical_ip_literal(raw)

            try:
                validated = _validate_allowlist_entry(raw)
                self.assertIsInstance(validated, str)
            except (UsageError, ValueError):
                pass

            for mode in ("open", "allowlist", "offline"):
                allowed, reason = guard.evaluate_egress(
                    box_id="box_fuzz",
                    agent_id="root",
                    host=raw,
                    port=443,
                    resolved_ips=[raw] if raw else [],
                    network_mode=mode,
                    allow_lan=False,
                    allowlist=["api.example.com"],
                )
                self.assertIsInstance(allowed, bool)
                self.assertIsInstance(reason, str)
                if mode == "offline":
                    self.assertFalse(allowed)

        # Firewall rule generation must also reject or safely handle malformed allowlist entries
        for raw in host_samples[:40]:
            try:
                rules = generate_firewall_rules(network_mode="allowlist", allow_lan=False, allowlist=[raw])
                self.assertIsInstance(rules, dict)
            except (UsageError, ValueError):
                pass

        conn.close()
        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 4.0, f"box network fuzz took too long: {elapsed:.2f}s")

    def test_fuzz_kernel_network_guard(self) -> None:
        rng = random.Random(FUZZ_SEED + 2)
        ip_samples = list(_ADVERSARIAL_STRINGS) + [
            "127.0.0.1",
            "169.254.169.254",
            "::1",
            "::ffff:169.254.169.254",
            "fe80::1%eth0",
            "fc00::1",
            "8.8.8.8",
            "2606:4700:4700::1111",
        ] + _gen_random_strings(rng, count=80, max_len=128)

        url_samples = list(_ADVERSARIAL_STRINGS) + [
            f"https://{s}/path" for s in _gen_random_strings(rng, count=60, max_len=96)
        ] + [
            f"http://{s}:8080" for s in _gen_random_strings(rng, count=40, max_len=96)
        ]

        policy = _AllowAllPolicyStub()

        def _fake_getaddrinfo(host: str, port: Any, *args: Any, **kwargs: Any) -> list[Any]:
            # Never perform real DNS during fuzz tests.
            try:
                ip = ipaddress.ip_address(host.strip("[]"))
                fam = socket.AF_INET6 if ip.version == 6 else socket.AF_INET
                return [(fam, socket.SOCK_STREAM, 6, "", (str(ip), int(port or 80)))]
            except ValueError:
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", int(port or 80)))]

        t0 = time.monotonic()
        for raw_ip in ip_samples:
            try:
                ip_obj = _normalize_ip(raw_ip)
                _ = _is_cloud_metadata_or_link_local(ip_obj)
                _ = _is_disallowed_private_ip(ip_obj)
            except ValueError:
                pass
            _ = _format_host_header(raw_ip, "https", 443)

        with patch("aios.kernel.network_guard.socket.getaddrinfo", side_effect=_fake_getaddrinfo):
            for url in url_samples:
                try:
                    resolved = validate_url_and_resolve(policy, "root", url)
                    self.assertIsInstance(resolved.ip, str)
                except (AIOSError, PolicyDeniedError, UsageError, ValueError):
                    pass

        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 4.0, f"network_guard fuzz took too long: {elapsed:.2f}s")

    def test_fuzz_formatting_engine(self) -> None:
        rng = random.Random(FUZZ_SEED + 3)
        strings = list(_ADVERSARIAL_STRINGS) + _gen_random_strings(rng, count=60, max_len=200)

        # Build deeply nested structure (depth 40)
        deep: Any = {"leaf": "x\x00y\x1b[31m"}
        for i in range(40):
            deep = {f"level_{i}": [deep, i, None, True, "\x00"]}

        weird_payloads: list[Any] = [
            None,
            "",
            0,
            -1,
            3.14159,
            True,
            False,
            [],
            {},
            [None, 1, "str", {"k": None}, []],
            deep,
            {"lines": strings[:10], "items": [{"id": s, "status": s, "ts": s} for s in strings[:8]]},
            {"notes": [{"path": s, "title": s, "score": 0.5, "tags": [s]} for s in strings[:5]]},
        ]

        t0 = time.monotonic()
        with patch.dict(os.environ, {"NO_COLOR": "1"}, clear=False):
            for s in strings:
                self.assertIsInstance(_strip_ansi(s), str)
                self.assertIsInstance(_truncate(s, 32), str)
            self.assertIsInstance(format_table(["A", "B"], [[s, s] for s in strings[:20]]), str)
            self.assertIsInstance(format_json(deep), str)
            self.assertIsInstance(format_ndjson(weird_payloads), str)

            # Fuzz every registered command formatter with adversarial/malformed shapes
            for cmd_name in _COMMAND_FORMATTERS:
                for payload in weird_payloads[:8]:
                    res = CommandResult(
                        ok=True,
                        command=cmd_name,
                        exit_code=0,
                        agent_id="root",
                        duration_ms=1.0,
                        data=payload,
                    )
                    for as_json, quiet in ((False, False), (True, False), (False, True)):
                        rendered = format_result(res, as_json=as_json, quiet=quiet)
                        self.assertIsInstance(rendered, str)

        elapsed = time.monotonic() - t0
        self.assertLess(elapsed, 4.0, f"formatting fuzz took too long: {elapsed:.2f}s")

    def test_concurrent_20_threads_brain_and_kernel_sqlite(self) -> None:
        """20 concurrent threads issuing Brain queries + kernel commands against a shared SQLite store."""
        num_threads = 20
        iters_per_thread = 5
        baseline_threads = {t.ident for t in threading.enumerate()}

        with tempfile.TemporaryDirectory(prefix="aios_p4_load_") as tmpdir:
            cfg = AIOSConfig(home_dir=Path(tmpdir))
            ctx = build_kernel(cfg, enable_browser=False)
            dispatcher = CommandDispatcher(ctx)

            try:
                # Seed a few notes so brain.search / brain.recent have data from the start
                for i in range(5):
                    seed_res = dispatcher.dispatch(
                        "brain.write",
                        {
                            "path": f"seed-note-{i}",
                            "title": f"Seed Note {i}",
                            "body": f"Initial shared knowledge note {i} about distributed SQLite concurrency.",
                            "tags": ["seed", "concurrency"],
                        },
                        agent_id="root",
                    )
                    self.assertTrue(seed_res.ok, f"Seed brain.write failed: {seed_res.error}")

                barrier = threading.Barrier(num_threads, timeout=10.0)
                errors: list[str] = []
                errors_lock = threading.Lock()
                completed_ops = [0] * num_threads

                def _worker(tid: int) -> None:
                    try:
                        barrier.wait()
                        for step in range(iters_per_thread):
                            # 1. Brain write (every other step) or Brain search/recent
                            if step % 2 == 0:
                                r1 = dispatcher.dispatch(
                                    "brain.write",
                                    {
                                        "path": f"load/thread-{tid}-note-{step}",
                                        "title": f"Thread {tid} Note {step}",
                                        "body": f"Concurrent note from worker {tid} iteration {step} testing SQLite WAL.",
                                        "tags": [f"t{tid}", "loadtest"],
                                    },
                                    agent_id="root",
                                )
                            else:
                                r1 = dispatcher.dispatch(
                                    "brain.search",
                                    {"query": "SQLite concurrency", "limit": 5},
                                    agent_id="root",
                                )
                            if not r1.ok:
                                with errors_lock:
                                    errors.append(f"t{tid} step{step} brain op failed: {r1.error}")

                            # 2. Kernel memory write + read + status
                            r2 = dispatcher.dispatch(
                                "memory.set",
                                {
                                    "namespace": "loadtest",
                                    "key": f"load.t{tid}.s{step}",
                                    "value": {"tid": tid, "step": step},
                                },
                                agent_id="root",
                            )
                            if not r2.ok:
                                with errors_lock:
                                    errors.append(f"t{tid} step{step} memory.set failed: {r2.error}")

                            r3 = dispatcher.dispatch("brain.recent", {"limit": 5}, agent_id="root")
                            if not r3.ok:
                                with errors_lock:
                                    errors.append(f"t{tid} step{step} brain.recent failed: {r3.error}")

                            r4 = dispatcher.dispatch("system.status", {}, agent_id="root")
                            if not r4.ok:
                                with errors_lock:
                                    errors.append(f"t{tid} step{step} system.status failed: {r4.error}")

                            completed_ops[tid] += 4
                    except Exception as exc:
                        with errors_lock:
                            errors.append(f"t{tid} uncaught {type(exc).__name__}: {exc}")

                threads = [
                    threading.Thread(target=_worker, args=(i,), name=f"p4-load-{i}", daemon=True)
                    for i in range(num_threads)
                ]
                t0 = time.monotonic()
                for t in threads:
                    t.start()
                for t in threads:
                    t.join(timeout=30.0)
                    self.assertFalse(t.is_alive(), f"Worker thread {t.name} hung / leaked")

                elapsed = time.monotonic() - t0
                locked_errors = [e for e in errors if "database is locked" in e.lower()]
                self.assertEqual(locked_errors, [], f"SQLite lock errors encountered: {locked_errors}")
                self.assertEqual(errors, [], f"Concurrency errors encountered: {errors[:10]}")
                self.assertEqual(sum(completed_ops), num_threads * iters_per_thread * 4)
                self.assertLess(elapsed, 30.0, f"20-thread load test too slow: {elapsed:.2f}s")
            finally:
                ctx.store.close()

        # Verify zero leaked worker threads
        remaining = [
            t.name
            for t in threading.enumerate()
            if t.ident not in baseline_threads and t.name.startswith("p4-load-")
        ]
        self.assertEqual(remaining, [], f"Leaked load-test threads: {remaining}")


if __name__ == "__main__":
    unittest.main()
