"""Route-level tests for POST /api/mark_update_read.

The route function is called directly against an in-memory SQLite database,
so the counter arithmetic (view-once guard, follow/unfollow decrement) is
exercised without Postgres or Redis. The DATABASE_URL default below only
satisfies the app's import-time scheme check; the test never opens it.
"""
import asyncio
import os
import time
import unittest
from uuid import uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

os.environ.setdefault(
    "DATABASE_URL", "postgresql+asyncpg://test:test@localhost/test"
)

from app.database.db import Base
from app.database.models import Update, UpdateView
from app.models.updates import MarkUpdateRead
from app.routes.updates import mark_update_read


class MarkUpdateReadTests(unittest.TestCase):
    def setUp(self):
        self._seq = 5000

    def _make_update(self, follows: int = 0) -> Update:
        self._seq += 1
        return Update(
            # SQLite does not alias a BigInteger PK to its rowid, so the
            # sequence is seeded explicitly (Postgres generates it).
            seq=self._seq,
            update_id=str(uuid4()),
            user_id="author-1",
            nickname="Ada",
            text="Hello world",
            media=False,
            annotated=True,
            expires_at=int(time.time()) + 3600,
            follows=follows,
        )

    def _run(self, follow: bool, unfollow: bool, seed_follows: int) -> dict:
        async def run():
            engine = create_async_engine("sqlite+aiosqlite://")
            async with engine.begin() as conn:
                await conn.run_sync(Base.metadata.create_all)
            session = async_sessionmaker(engine, expire_on_commit=False)()
            try:
                row = self._make_update(follows=seed_follows)
                session.add(row)
                await session.commit()

                await mark_update_read(
                    mark=MarkUpdateRead(
                        update_id=row.update_id, follow=follow, unfollow=unfollow
                    ),
                    user={"sub": "viewer-1"},
                    db=session,
                )

                stored = (
                    await session.execute(
                        select(Update).where(Update.update_id == row.update_id)
                    )
                ).scalar_one()
                views = len(
                    (
                        await session.execute(
                            select(UpdateView).where(
                                UpdateView.update_id == row.update_id
                            )
                        )
                    ).all()
                )
                return {"follows": stored.follows, "views": views}
            finally:
                await session.close()
                await engine.dispose()

        return asyncio.run(run())

    def test_unfollow_decrements_follows(self):
        self.assertEqual(self._run(False, True, seed_follows=3)["follows"], 2)

    def test_unfollow_clamps_at_zero(self):
        self.assertEqual(self._run(False, True, seed_follows=0)["follows"], 0)

    def test_follow_increments_follows(self):
        self.assertEqual(self._run(True, False, seed_follows=1)["follows"], 2)

    def test_view_counts_once_per_user(self):
        result = self._run(False, False, seed_follows=0)
        self.assertEqual(result["views"], 1)


if __name__ == "__main__":
    unittest.main()
