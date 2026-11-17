"""Route-store tests for the per-pair message inbox cap.

POST /api/message must allow at most MAX_PENDING_PER_PAIR (50) undelivered
messages from one sender to one recipient -- 50 to A, 50 to B, 50 to C -- and
a resend of an already-held message stays a no-op even at the cap.

store_message is called directly against an in-memory SQLite database (the
app itself is PostgreSQL-only). The Postgres advisory lock is patched out,
and the messages table is created by hand with an INTEGER primary key so
SQLite can auto-assign seq the way the Postgres sequence does.
"""
import asyncio
import os
import time
import unittest
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy import text

os.environ.setdefault(
    "DATABASE_URL", "postgresql+asyncpg://test:test@localhost/test"
)

from app.database.db import Base
from app.database import message_store
from app.database.message_store import MAX_PENDING_PER_PAIR, store_message

SENDER = "s" * 32
RECIPIENT_A = "a" * 32
RECIPIENT_B = "b" * 32

MESSAGES_TABLE_SQL = """
CREATE TABLE messages (
    seq INTEGER PRIMARY KEY,
    recipient_id VARCHAR(36) NOT NULL,
    sender_id VARCHAR(36) NOT NULL,
    username VARCHAR(20) NOT NULL,
    avatar VARCHAR(50),
    message_id INTEGER NOT NULL,
    message VARCHAR(300) NOT NULL,
    timestamp INTEGER NOT NULL,
    server_id VARCHAR(64) NOT NULL,
    expires_at INTEGER NOT NULL,
    UNIQUE (recipient_id, sender_id, message_id)
)
"""


def _send_kwargs(message_id: int, recipient_id: str = RECIPIENT_A) -> dict:
    now = int(time.time())
    return {
        "recipient_id": recipient_id,
        "sender_id": SENDER,
        "username": "Sender",
        "avatar": None,
        "message_id": message_id,
        "message": f"hello {message_id}",
        "timestamp": now,
        "server_id": "server_1",
        "expires_at": now + 7 * 24 * 3600,
    }


class MessageInboxCapTests(unittest.IsolatedAsyncioTestCase):
    async def _make_db(self):
        engine = create_async_engine("sqlite+aiosqlite://")
        async with engine.begin() as conn:
            tables = [
                table
                for table in Base.metadata.sorted_tables
                if table.name != "messages"
            ]
            await conn.run_sync(
                lambda sync_conn: Base.metadata.create_all(
                    sync_conn, tables=tables
                )
            )
            await conn.execute(text(MESSAGES_TABLE_SQL))
        return engine, async_sessionmaker(engine, expire_on_commit=False)()

    async def test_reaching_the_cap_is_allowed(self):
        engine, db = await self._make_db()
        with patch.object(
            message_store, "_lock_pair_inbox", new=AsyncMock()
        ):
            for message_id in range(MAX_PENDING_PER_PAIR):
                stored = await store_message(
                    db, **_send_kwargs(message_id)
                )
                self.assertTrue(stored)
            with self.assertRaises(HTTPException) as ctx:
                await store_message(db, **_send_kwargs(MAX_PENDING_PER_PAIR))
        self.assertEqual(ctx.exception.status_code, 429)
        await db.close()
        await engine.dispose()

    async def test_cap_is_per_pair_not_global(self):
        engine, db = await self._make_db()
        with patch.object(
            message_store, "_lock_pair_inbox", new=AsyncMock()
        ):
            for message_id in range(MAX_PENDING_PER_PAIR):
                await store_message(
                    db, **_send_kwargs(message_id, recipient_id=RECIPIENT_A)
                )
            stored = await store_message(
                db, **_send_kwargs(0, recipient_id=RECIPIENT_B)
            )
        self.assertTrue(stored)
        await db.close()
        await engine.dispose()

    async def test_resend_at_cap_is_an_idempotent_noop(self):
        engine, db = await self._make_db()
        with patch.object(
            message_store, "_lock_pair_inbox", new=AsyncMock()
        ):
            for message_id in range(MAX_PENDING_PER_PAIR):
                await store_message(
                    db, **_send_kwargs(message_id)
                )
            resent = await store_message(
                db, **_send_kwargs(0)
            )
        self.assertFalse(resent)
        await db.close()
        await engine.dispose()

    async def test_expired_rows_do_not_count_toward_the_cap(self):
        engine, db = await self._make_db()
        with patch.object(
            message_store, "_lock_pair_inbox", new=AsyncMock()
        ):
            for message_id in range(MAX_PENDING_PER_PAIR):
                kwargs = _send_kwargs(message_id)
                kwargs["expires_at"] = int(time.time()) - 1
                await store_message(db, **kwargs)
            stored = await store_message(
                db, **_send_kwargs(MAX_PENDING_PER_PAIR)
            )
        self.assertTrue(stored)
        await db.close()
        await engine.dispose()


if __name__ == "__main__":
    unittest.main()
