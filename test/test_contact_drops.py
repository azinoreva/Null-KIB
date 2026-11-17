"""Tests for contact-drop delivery semantics.

pop_contact_drops must deliver live drops exactly once: one pop returns them
and empties the inbox; a second pop returns nothing. Expired drops are never
delivered. save_contact_drop must compile to a valid Postgres upsert on the
unique (recipient_id, sender_id) pair (checked without a database by
compiling the captured statement against the postgresql dialect).

pop_contact_drops runs against an in-memory SQLite database (the app itself
is PostgreSQL-only); the contact_drops table is created by hand with an
INTEGER primary key so SQLite can auto-assign id the way the Postgres
sequence does.
"""
import asyncio
import os
import unittest

from sqlalchemy import text
from sqlalchemy.dialects import postgresql
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

os.environ.setdefault(
    "DATABASE_URL", "postgresql+asyncpg://test:test@localhost/test"
)

from app.database.db import Base
from app.models.connections import (
    _drop_to_doc,
    pop_contact_drops,
    save_contact_drop,
)

SENDER_1 = "s1" * 16
SENDER_2 = "s2" * 16
RECIPIENT = "r" * 32

CONTACT_DROPS_TABLE_SQL = """
CREATE TABLE contact_drops (
    id INTEGER PRIMARY KEY,
    recipient_id VARCHAR(36) NOT NULL,
    sender_id VARCHAR(36) NOT NULL,
    username VARCHAR(50) NOT NULL,
    title VARCHAR(100) NOT NULL,
    bio VARCHAR(500) NOT NULL,
    public_key VARCHAR(128) NOT NULL,
    avatar VARCHAR(1000),
    date_created INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    UNIQUE (recipient_id, sender_id)
)
"""


class CapturingDB:
    """Records the executed statement; used to validate the upsert SQL."""

    def __init__(self):
        self.statements = []

    async def execute(self, statement):
        self.statements.append(statement)

    async def commit(self):
        pass


def _contact(sender: str) -> dict:
    return {
        "username": f"Contact {sender[:2]}",
        "title": "A title",
        "bio": "A bio",
        "public_key": "k" * 64,
        "avatar": None,
    }


class ContactDropPopTests(unittest.IsolatedAsyncioTestCase):
    async def _make_db(self):
        engine = create_async_engine("sqlite+aiosqlite://")
        async with engine.begin() as conn:
            tables = [
                table
                for table in Base.metadata.sorted_tables
                if table.name != "contact_drops"
            ]
            await conn.run_sync(
                lambda sync_conn: Base.metadata.create_all(
                    sync_conn, tables=tables
                )
            )
            await conn.execute(text(CONTACT_DROPS_TABLE_SQL))
        return engine, async_sessionmaker(engine, expire_on_commit=False)()

    async def test_pop_delivers_once_and_empties(self):
        engine, db = await self._make_db()
        try:
            import time

            now = int(time.time())
            from sqlalchemy import insert as sa_insert
            from app.database.models import ContactDrop

            for sender in (SENDER_1, SENDER_2):
                await db.execute(
                    sa_insert(ContactDrop).values(
                        recipient_id=RECIPIENT,
                        sender_id=sender,
                        username="U",
                        title="T",
                        bio="B",
                        public_key="k" * 64,
                        avatar=None,
                        date_created=now,
                        expires_at=now + 600,
                    )
                )
            await db.commit()

            contacts = await pop_contact_drops(db, RECIPIENT)
            self.assertEqual(len(contacts), 2)
            self.assertEqual(
                [c["sender_id"] for c in contacts], [SENDER_1, SENDER_2]
            )

            again = await pop_contact_drops(db, RECIPIENT)
            self.assertEqual(again, [])
        finally:
            await db.close()
            await engine.dispose()

    async def test_pop_never_delivers_expired_drops(self):
        engine, db = await self._make_db()
        try:
            import time

            now = int(time.time())
            from sqlalchemy import insert as sa_insert
            from app.database.models import ContactDrop

            await db.execute(
                sa_insert(ContactDrop).values(
                    recipient_id=RECIPIENT,
                    sender_id=SENDER_1,
                    username="U",
                    title="T",
                    bio="B",
                    public_key="k" * 64,
                    avatar=None,
                    date_created=now,
                    expires_at=now - 1,
                )
            )
            await db.commit()

            contacts = await pop_contact_drops(db, RECIPIENT)
            self.assertEqual(contacts, [])
        finally:
            await db.close()
            await engine.dispose()

    async def test_save_compiles_to_a_postgres_upsert(self):
        db = CapturingDB()
        await save_contact_drop(
            db, RECIPIENT, SENDER_1, _contact(SENDER_1), 600
        )
        self.assertEqual(len(db.statements), 2)
        compiled = str(
            db.statements[1].compile(dialect=postgresql.dialect())
        )
        self.assertIn("ON CONFLICT", compiled)
        self.assertIn("DO UPDATE SET", compiled)
        self.assertIn("recipient_id", compiled)
        self.assertIn("sender_id", compiled)


if __name__ == "__main__":
    unittest.main()
