"""SQLite (WAL) for small transactional state shared by services: users, sessions, refresh
tokens, workflow state, the hash-chained audit log, the outbox. Each service owns its tables by prefix."""
from __future__ import annotations

import sqlite3
import threading
from contextlib import contextmanager
from pathlib import Path
from typing import Iterator

from .settings import get_settings

_local = threading.local()


def connect(path: Path | None = None) -> sqlite3.Connection:
    p = Path(path or get_settings().oltp_db)
    p.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(p, timeout=10, isolation_level=None, check_same_thread=False)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA synchronous=NORMAL")
    con.execute("PRAGMA foreign_keys=ON")
    con.execute("PRAGMA busy_timeout=10000")
    return con


class Oltp:
    """Thread-local connections; `tx()` opens BEGIN IMMEDIATE so read-modify-write sequences serialise."""

    def __init__(self, path: Path | None = None):
        self.path = Path(path or get_settings().oltp_db)

    def con(self) -> sqlite3.Connection:
        cons = getattr(_local, "cons", None)
        if cons is None:
            cons = _local.cons = {}
        c = cons.get(self.path)
        if c is None:
            c = cons[self.path] = connect(self.path)
        return c

    @contextmanager
    def tx(self) -> Iterator[sqlite3.Connection]:
        c = self.con()
        c.execute("BEGIN IMMEDIATE")
        try:
            yield c
        except BaseException:
            c.execute("ROLLBACK")
            raise
        else:
            c.execute("COMMIT")

    def migrate(self, ddl: str, attempts: int = 30) -> None:
        """Idempotent DDL. Many services start together and share one SQLite file, so a busy database is retried
        with backoff instead of failing start-up."""
        import time as _time
        for i in range(attempts):
            try:
                self.con().executescript(ddl)
                return
            except sqlite3.OperationalError as e:
                if "locked" not in str(e) and "busy" not in str(e):
                    raise
                _time.sleep(min(2.0, 0.1 * (i + 1)))
        self.con().executescript(ddl)
