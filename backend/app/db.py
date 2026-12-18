"""Dual SQLite layer: immutable evidence.db + single-worker WAL state.db."""

from __future__ import annotations

import asyncio
import sqlite3
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import AsyncIterator

import aiosqlite

from .config import get_settings

# Global write lock serialized inside the single Uvicorn worker
_STATE_WRITE_LOCK = asyncio.Lock()


def _evidence_uri(path: Path) -> str:
    resolved = path.resolve().as_posix()
    return f"file:{resolved}?mode=ro&immutable=1"


@asynccontextmanager
async def get_evidence_db() -> AsyncIterator[aiosqlite.Connection]:
    """Open an immutable read-only connection to evidence.db."""
    settings = get_settings()
    uri = _evidence_uri(settings.evidence_db_path)
    conn = await aiosqlite.connect(uri, uri=True)
    conn.row_factory = aiosqlite.Row
    try:
        yield conn
    finally:
        await conn.close()


async def _configure_state_conn(conn: aiosqlite.Connection) -> None:
    await conn.execute("PRAGMA journal_mode=WAL;")
    await conn.execute("PRAGMA synchronous=NORMAL;")
    await conn.execute("PRAGMA busy_timeout=5000;")
    await conn.execute("PRAGMA temp_store=MEMORY;")
    await conn.execute("PRAGMA foreign_keys=ON;")


async def init_state_db() -> None:
    """Initialize state.db tables and WAL pragmas at application startup."""
    settings = get_settings()
    settings.state_db_path.parent.mkdir(parents=True, exist_ok=True)
    async with _STATE_WRITE_LOCK:
        conn = await aiosqlite.connect(str(settings.state_db_path))
        try:
            await _configure_state_conn(conn)
            await conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    workbench_token TEXT NOT NULL,
                    unlocked_stage INTEGER NOT NULL DEFAULT 1,
                    solved INTEGER NOT NULL DEFAULT 0,
                    created_at INTEGER NOT NULL,
                    last_reset_at INTEGER NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS stage_submissions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    stage INTEGER NOT NULL,
                    submitted_at INTEGER NOT NULL,
                    FOREIGN KEY(session_id) REFERENCES sessions(session_id) ON DELETE CASCADE
                );

                CREATE TABLE IF NOT EXISTS used_cursors (
                    cursor_id TEXT PRIMARY KEY,
                    session_id TEXT NOT NULL,
                    expires_at INTEGER NOT NULL
                );

                CREATE TABLE IF NOT EXISTS rate_limits (
                    session_id TEXT NOT NULL,
                    window_start INTEGER NOT NULL,
                    count INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY(session_id)
                );

                CREATE TABLE IF NOT EXISTS instance_meta (
                    key TEXT PRIMARY KEY,
                    value TEXT NOT NULL
                );

                CREATE INDEX IF NOT EXISTS idx_used_cursors_exp ON used_cursors(expires_at);
                """
            )
            # Persist instance_secret across restarts if state.db resides on persistent storage
            cursor = await conn.execute(
                "SELECT value FROM instance_meta WHERE key = 'instance_secret'"
            )
            row = await cursor.fetchone()
            if row is None:
                await conn.execute(
                    "INSERT INTO instance_meta(key, value) VALUES('instance_secret', ?)",
                    (settings.instance_secret,),
                )
            else:
                settings.instance_secret = row[0]
            await conn.commit()
        finally:
            await conn.close()


@asynccontextmanager
async def get_state_read() -> AsyncIterator[aiosqlite.Connection]:
    """Read-only connection to state.db for GET routes (zero writes)."""
    settings = get_settings()
    conn = await aiosqlite.connect(f"file:{settings.state_db_path.resolve().as_posix()}?mode=ro", uri=True)
    conn.row_factory = aiosqlite.Row
    await conn.execute("PRAGMA busy_timeout=5000;")
    try:
        yield conn
    finally:
        await conn.close()


@asynccontextmanager
async def get_state_write() -> AsyncIterator[aiosqlite.Connection]:
    """Serialized write connection to state.db protected by asyncio.Lock."""
    settings = get_settings()
    async with _STATE_WRITE_LOCK:
        conn = await aiosqlite.connect(str(settings.state_db_path))
        conn.row_factory = aiosqlite.Row
        await _configure_state_conn(conn)
        try:
            yield conn
            await conn.commit()
        except Exception:
            await conn.rollback()
            raise
        finally:
            await conn.close()


async def cleanup_expired_state() -> None:
    """Prune expired single-use cursor nonces."""
    now = int(time.time())
    async with get_state_write() as conn:
        await conn.execute("DELETE FROM used_cursors WHERE expires_at < ?", (now,))


def verify_evidence_db_exists() -> None:
    """Ensure immutable evidence.db exists and is readable synchronously at boot."""
    settings = get_settings()
    if not settings.evidence_db_path.exists():
        raise RuntimeError(f"Missing evidence database at {settings.evidence_db_path}")
    conn = sqlite3.connect(_evidence_uri(settings.evidence_db_path), uri=True)
    try:
        conn.execute("SELECT 1 FROM buckets LIMIT 1").fetchone()
    finally:
        conn.close()
