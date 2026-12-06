# Copyright (c) 2026 kivitas
# SPDX-License-Identifier: MIT

"""Unattended, per-space (tenant) scheduling of the Brain librarian.

The scheduler owns no threads: the daemon's background worker calls :meth:`LibrarianScheduler.maybe_run`
(typically via ``asyncio.to_thread``). Each space is processed by its own ``run_pass(space=...)`` so
each tenant (``agent-<id>``, ``shared``, ...) keeps an independent high-water mark and a failure in one
space never blocks the others. :meth:`stop` makes an in-flight run exit between spaces and waits for it,
so no work outlives daemon shutdown.
"""

from __future__ import annotations

import os
import threading
import time
from typing import Any, Optional

from aios.brain.librarian import BrainLibrarian

ENV_INTERVAL = "AIOS_LIBRARIAN_INTERVAL"
DEFAULT_INTERVAL_S = 60.0
_PENDING_SQL = """
SELECT space, MAX(seq) AS max_seq FROM brain_events
WHERE kind NOT LIKE 'note.%' AND kind NOT LIKE 'edge.%' AND kind NOT LIKE 'librarian.%'
GROUP BY space
ORDER BY space ASC
"""


def resolve_librarian_interval(env: Optional[dict[str, str]] = None) -> float:
    """Interval seconds from ``AIOS_LIBRARIAN_INTERVAL`` (0 or negative disables; invalid -> default)."""
    raw = (env if env is not None else os.environ).get(ENV_INTERVAL)
    if raw is None or not str(raw).strip():
        return DEFAULT_INTERVAL_S
    try:
        value = float(str(raw).strip())
    except ValueError:
        return DEFAULT_INTERVAL_S
    return value if value > 0 else 0.0


class LibrarianScheduler:
    """Runs the librarian incrementally for every space that has unprocessed events."""

    def __init__(
        self,
        librarian: BrainLibrarian,
        interval_s: float = DEFAULT_INTERVAL_S,
        batch_limit: int = 200,
        max_batches_per_space: int = 5,
        max_spaces_per_tick: int = 8,
        max_tick_seconds: float = 2.0,
    ) -> None:
        self.librarian = librarian
        self.interval_s = max(0.0, float(interval_s))
        self.batch_limit = max(1, int(batch_limit))
        self.max_batches_per_space = max(1, int(max_batches_per_space))
        self.max_spaces_per_tick = max(1, int(max_spaces_per_tick))
        self.max_tick_seconds = max(0.0, float(max_tick_seconds))
        self._run_lock = threading.Lock()
        self._stop = threading.Event()
        self._last_run = time.monotonic()
        self._rr_cursor: str = ""
        self.runs = 0
        self.last_summary: dict[str, Any] = {}

    @property
    def enabled(self) -> bool:
        return self.interval_s > 0 and not self._stop.is_set()

    def due(self, now: Optional[float] = None) -> bool:
        if not self.enabled:
            return False
        ref = time.monotonic() if now is None else now
        return ref - self._last_run >= self.interval_s

    def maybe_run(self, now: Optional[float] = None) -> Optional[dict[str, Any]]:
        """Run a tick if the interval elapsed (never overlapping, never after ``stop``)."""
        if not self.due(now):
            return None
        return self.run_once()

    def _tick_budget_exceeded(self, tick_start: float) -> bool:
        return self.max_tick_seconds > 0.0 and (time.monotonic() - tick_start) >= self.max_tick_seconds

    def run_once(self) -> Optional[dict[str, Any]]:
        """Process pending spaces up to the per-tick budget. Returns ``None`` if stopped or active."""
        if self._stop.is_set() or not self._run_lock.acquire(blocking=False):
            return None
        try:
            if self._stop.is_set():
                return None
            tick_start = time.monotonic()
            self._last_run = tick_start
            summary: dict[str, Any] = {
                "spaces": {},
                "errors": {},
                "notes_created": 0,
                "processed_events": 0,
                "deferred_spaces": 0,
            }
            try:
                rows = self.librarian.brain.store.fetchall(_PENDING_SQL)
            except Exception as exc:  # store closed / locked: skip this tick
                summary["errors"]["_scan"] = str(exc)
                self.last_summary = summary
                return summary

            pending: list[tuple[str, int]] = []
            for row in rows:
                if self._stop.is_set():
                    break
                space = str(row["space"])
                max_seq = int(row["max_seq"])
                if max_seq > self.librarian.get_last_event_seq(space=space):
                    pending.append((space, max_seq))

            if pending:
                start_idx = 0
                if self._rr_cursor:
                    for idx, (space, _max_seq) in enumerate(pending):
                        if space > self._rr_cursor:
                            start_idx = idx
                            break
                ordered = pending[start_idx:] + pending[:start_idx]
            else:
                ordered = []

            spaces_processed = 0
            for space, max_seq in ordered:
                if self._stop.is_set():
                    break
                if spaces_processed >= self.max_spaces_per_tick:
                    break
                if spaces_processed > 0 and self._tick_budget_exceeded(tick_start):
                    break
                self._rr_cursor = space
                spaces_processed += 1
                try:
                    for batch_idx in range(self.max_batches_per_space):
                        if self._stop.is_set():
                            break
                        if batch_idx > 0 and self._tick_budget_exceeded(tick_start):
                            break
                        res = self.librarian.run_pass(limit=self.batch_limit, space=space)
                        agg = summary["spaces"].setdefault(space, {"processed_events": 0, "notes_created": 0})
                        agg["processed_events"] += int(res.get("processed_events", 0))
                        agg["notes_created"] += int(res.get("notes_created", 0))
                        summary["processed_events"] += int(res.get("processed_events", 0))
                        summary["notes_created"] += int(res.get("notes_created", 0))
                        if int(res.get("last_event_seq", 0)) >= max_seq:
                            break
                except Exception as exc:
                    summary["errors"][space] = f"{type(exc).__name__}: {exc}"

            summary["deferred_spaces"] = max(0, len(ordered) - spaces_processed)
            self.runs += 1
            self.last_summary = summary
            return summary
        finally:
            self._run_lock.release()

    def stop(self, timeout: float = 5.0) -> bool:
        """Stop scheduling and wait (bounded) for an in-flight run to finish. True if idle."""
        self._stop.set()
        got = self._run_lock.acquire(timeout=max(0.0, timeout))
        if got:
            self._run_lock.release()
        return got
