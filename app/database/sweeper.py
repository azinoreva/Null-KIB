"""
Replaces Redis TTLs. SQL cascades remove update views; update comments are
stored in LMDB and explicitly removed when their update expires. Messages and
contact drops expire by column.

Reads must still filter `expires_at > now`; the sweeper only reclaims space.
"""
import asyncio
import contextlib
import time
from typing import Optional

from sqlalchemy import delete, select

from app.database.db import SessionLocal
from app.database.models import ContactDrop, Message, Update
from app.log import logger
from app.utility.update_feed_cache import update_feed_cache

SWEEP_INTERVAL_SECONDS = 60
ORPHAN_SCAN_CHUNK = 500
_task: Optional[asyncio.Task] = None


async def prune_orphan_comments() -> int:
    """Delete LMDB comment lists whose update no longer exists in Postgres.

    sweep_once deletes the DB rows first and the LMDB comments second, so a
    crash between the two leaves comment lists behind for updates that are
    gone. This runs at startup: anything a crash left behind is reclaimed on
    the next boot instead of living in LMDB forever. Returns the number of
    orphaned lists removed.
    """
    comment_ids = await update_feed_cache.list_comment_update_ids()
    if not comment_ids:
        return 0

    orphan_ids: list[str] = []
    async with SessionLocal() as db:
        for start in range(0, len(comment_ids), ORPHAN_SCAN_CHUNK):
            chunk = comment_ids[start : start + ORPHAN_SCAN_CHUNK]
            result = await db.execute(
                select(Update.update_id).where(Update.update_id.in_(chunk))
            )
            alive = set(result.scalars())
            orphan_ids.extend(
                update_id for update_id in chunk if update_id not in alive
            )

    if orphan_ids:
        await update_feed_cache.delete_comments_for_updates(orphan_ids)
    return len(orphan_ids)


async def sweep_once() -> dict[str, int]:
    now = int(time.time())
    async with SessionLocal() as db:
        expired_update_ids = list(
            (
                await db.execute(
                    select(Update.update_id).where(Update.expires_at <= now)
                )
            ).scalars()
        )
        updates = await db.execute(delete(Update).where(Update.expires_at <= now))
        messages = await db.execute(delete(Message).where(Message.expires_at <= now))
        drops = await db.execute(
            delete(ContactDrop).where(ContactDrop.expires_at <= now)
        )
        await db.commit()
    await update_feed_cache.delete_comments_for_updates(expired_update_ids)
    return {
        "updates": updates.rowcount or 0,
        "messages": messages.rowcount or 0,
        "contact_drops": drops.rowcount or 0,
    }


async def start_sweeper() -> None:
    async def _loop() -> None:
        while True:
            await asyncio.sleep(SWEEP_INTERVAL_SECONDS)
            try:
                removed = await sweep_once()
                if any(removed.values()):
                    logger.info("DB sweep removed %s", removed)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning("DB sweeper error: %s", exc)

    global _task
    _task = asyncio.create_task(_loop())


async def stop_sweeper() -> None:
    global _task
    if _task is not None:
        _task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await _task
        _task = None