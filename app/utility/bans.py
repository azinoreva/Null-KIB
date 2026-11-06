"""
Ban list with two homes: PostgreSQL keeps the durable record, Redis keeps a
plain set of banned user_ids so passport checks bounce with one SISMEMBER.

On startup the DB is replayed into Redis (load_bans_into_redis); admin
ban/unban writes both sides, so they never drift apart while running.
"""
import time

from sqlalchemy import delete, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.db import SessionLocal
from app.database.models import BannedUser
from app.utility import _redis

# One Redis set holds every banned user_id. Rebuilds go to a staging key that
# is RENAMEd over the live one, so a reader never sees a half-loaded list.
BANNED_SET_KEY = "banned:user_ids"


async def load_bans_into_redis() -> int:
    """Rebuild the Redis ban set from the DB. Call once at startup."""
    async with SessionLocal() as db:
        result = await db.execute(select(BannedUser.user_id))
        user_ids = list(result.scalars())

    client = _redis.get_redis_client()
    staging = f"{BANNED_SET_KEY}:loading"
    pipe = client.pipeline(transaction=False)
    await pipe.delete(staging)
    if user_ids:
        await pipe.sadd(staging, *user_ids)
        await pipe.rename(staging, BANNED_SET_KEY)
    else:
        await pipe.delete(BANNED_SET_KEY)
    await pipe.execute()
    return len(user_ids)


async def is_banned(user_id: str) -> bool:
    """The hot check: one SISMEMBER, run wherever the passport is read."""
    return bool(await _redis.sismember(BANNED_SET_KEY, user_id))


async def ban_user(
    db: AsyncSession, user_id: str, reason: str | None, banned_by: str
) -> None:
    """Persist the ban (idempotent) and mirror it into Redis."""
    existing = await db.execute(
        select(BannedUser.user_id).where(BannedUser.user_id == user_id)
    )
    if existing.first() is None:
        db.add(
            BannedUser(
                user_id=user_id,
                reason=reason,
                banned_by=banned_by,
                banned_at=int(time.time()),
            )
        )
        try:
            await db.commit()
        except IntegrityError:
            # Two admins banned the same id concurrently: either row is fine.
            await db.rollback()
    await _redis.sadd(BANNED_SET_KEY, user_id)


async def unban_user(db: AsyncSession, user_id: str) -> bool:
    """Lift a ban from both stores. Returns whether a DB row existed."""
    result = await db.execute(
        delete(BannedUser).where(BannedUser.user_id == user_id)
    )
    await db.commit()
    await _redis.srem(BANNED_SET_KEY, user_id)
    return (result.rowcount or 0) > 0


async def list_bans(db: AsyncSession) -> list[BannedUser]:
    result = await db.execute(
        select(BannedUser).order_by(BannedUser.banned_at.desc())
    )
    return list(result.scalars())
