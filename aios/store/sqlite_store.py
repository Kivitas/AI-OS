from __future__ import annotations

import importlib.resources
import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Optional, Sequence, Union

Params = Union[Sequence[Any], Mapping[str, Any]]


def _load_schema_sql(schema_path: Optional[Union[str, Path]] = None) -> str:
    if schema_path is not None:
        return Path(schema_path).read_text(encoding="utf-8")
    try:
        return (
            importlib.resources.files("aios.store")
            .joinpath("schema.sql")
            .read_text(encoding="utf-8")
        )
    except Exception:
        return Path(__file__).resolve().with_name("schema.sql").read_text(
            encoding="utf-8"
        )


class SQLiteStore:
    """Thread-safe SQLite store wrapper with WAL mode, concurrent readers, and explicit transactions."""

    def __init__(
        self,
        db_path: Union[str, Path],
        schema_path: Optional[Union[str, Path]] = None,
    ) -> None:
        self._db_path_str = str(db_path)
        self._is_memory_db = (
            self._db_path_str == ":memory:"
            or self._db_path_str.startswith("file::memory:")
            or "mode=memory" in self._db_path_str
        )
        if self._db_path_str != ":memory:" and not self._db_path_str.startswith("file:"):
            Path(self._db_path_str).expanduser().resolve().parent.mkdir(
                parents=True, exist_ok=True
            )

        self._write_lock = threading.RLock()
        self._lock = self._write_lock  # backward-compatible alias
        self._tx_depth = 0
        self._tx_owner_thread_id: Optional[int] = None
        self._closed = False
        self._reader_local = threading.local()
        self._readers_lock = threading.Lock()
        self._read_conns: list[sqlite3.Connection] = []

        self._conn = sqlite3.connect(
            self._db_path_str,
            check_same_thread=False,
            timeout=10.0,
            isolation_level=None,
        )
        self._conn.row_factory = sqlite3.Row

        with self._write_lock:
            self._conn.execute("PRAGMA journal_mode = WAL;")
            self._conn.execute("PRAGMA foreign_keys = ON;")
            self._conn.execute("PRAGMA busy_timeout = 5000;")

            schema_sql = _load_schema_sql(schema_path)
            self._conn.executescript(schema_sql)
            self._conn.execute("PRAGMA foreign_keys = ON;")
            self._run_migrations()

    def _run_migrations(self) -> None:
        """Apply incremental schema migrations for existing SQLite databases."""
        cols = {
            row["name"]
            for row in self._conn.execute("PRAGMA table_info(audit_log)").fetchall()
        }
        if "prev_hash" not in cols:
            self._conn.execute("ALTER TABLE audit_log ADD COLUMN prev_hash TEXT;")
        if "entry_hash" not in cols:
            self._conn.execute("ALTER TABLE audit_log ADD COLUMN entry_hash TEXT;")

    def _in_current_thread_write_tx(self) -> bool:
        return (
            self._tx_depth > 0
            and self._tx_owner_thread_id == threading.get_ident()
        )

    def _get_read_conn(self) -> sqlite3.Connection:
        if self._closed:
            raise sqlite3.ProgrammingError("Cannot operate on a closed SQLiteStore.")
        if self._is_memory_db or self._in_current_thread_write_tx():
            return self._conn

        conn: Optional[sqlite3.Connection] = getattr(self._reader_local, "conn", None)
        if conn is not None:
            return conn

        uri = self._db_path_str.startswith("file:")
        conn = sqlite3.connect(
            self._db_path_str,
            uri=uri,
            check_same_thread=False,
            timeout=10.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout = 5000;")
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.execute("PRAGMA query_only = ON;")
        self._reader_local.conn = conn
        with self._readers_lock:
            if self._closed:
                conn.close()
                raise sqlite3.ProgrammingError("Cannot operate on a closed SQLiteStore.")
            self._read_conns.append(conn)
        return conn

    @contextmanager
    def transaction(self, immediate: bool = False) -> Iterator[sqlite3.Connection]:
        """Execute a block inside a SQLite transaction, with savepoint support if nested."""
        with self._write_lock:
            if self._closed:
                raise sqlite3.ProgrammingError("Cannot operate on a closed SQLiteStore.")

            tid = threading.get_ident()
            if self._tx_depth == 0:
                begin_stmt = "BEGIN IMMEDIATE" if immediate else "BEGIN"
                self._conn.execute(begin_stmt)
                self._tx_depth = 1
                self._tx_owner_thread_id = tid
                try:
                    yield self._conn
                except BaseException:
                    try:
                        self._conn.execute("ROLLBACK")
                    finally:
                        self._tx_depth = 0
                        self._tx_owner_thread_id = None
                    raise
                else:
                    try:
                        self._conn.execute("COMMIT")
                    finally:
                        self._tx_depth = 0
                        self._tx_owner_thread_id = None
            else:
                savepoint_name = f"aios_sp_{self._tx_depth}"
                self._conn.execute(f"SAVEPOINT {savepoint_name}")
                self._tx_depth += 1
                try:
                    yield self._conn
                except BaseException:
                    try:
                        self._conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint_name}")
                        self._conn.execute(f"RELEASE SAVEPOINT {savepoint_name}")
                    finally:
                        self._tx_depth -= 1
                    raise
                else:
                    try:
                        self._conn.execute(f"RELEASE SAVEPOINT {savepoint_name}")
                    finally:
                        self._tx_depth -= 1

    def execute(self, sql: str, params: Params = ()) -> sqlite3.Cursor:
        with self._write_lock:
            if self._closed:
                raise sqlite3.ProgrammingError("Cannot operate on a closed SQLiteStore.")
            return self._conn.execute(sql, params)

    def executemany(
        self, sql: str, seq_of_params: Iterable[Params]
    ) -> sqlite3.Cursor:
        with self._write_lock:
            if self._closed:
                raise sqlite3.ProgrammingError("Cannot operate on a closed SQLiteStore.")
            return self._conn.executemany(sql, seq_of_params)

    def fetchone(self, sql: str, params: Params = ()) -> Optional[sqlite3.Row]:
        if self._is_memory_db or self._in_current_thread_write_tx():
            with self._write_lock:
                if self._closed:
                    raise sqlite3.ProgrammingError("Cannot operate on a closed SQLiteStore.")
                cursor = self._conn.execute(sql, params)
                return cursor.fetchone()
        conn = self._get_read_conn()
        cursor = conn.execute(sql, params)
        return cursor.fetchone()

    def fetchall(self, sql: str, params: Params = ()) -> list[sqlite3.Row]:
        if self._is_memory_db or self._in_current_thread_write_tx():
            with self._write_lock:
                if self._closed:
                    raise sqlite3.ProgrammingError("Cannot operate on a closed SQLiteStore.")
                cursor = self._conn.execute(sql, params)
                return cursor.fetchall()
        conn = self._get_read_conn()
        cursor = conn.execute(sql, params)
        return cursor.fetchall()

    def close(self) -> None:
        with self._write_lock:
            if not self._closed:
                self._closed = True
                with self._readers_lock:
                    for rconn in self._read_conns:
                        try:
                            rconn.close()
                        except Exception:
                            pass
                    self._read_conns.clear()
                self._conn.close()

    def __enter__(self) -> "SQLiteStore":
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()
