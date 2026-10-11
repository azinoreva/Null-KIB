"""
Replaces Redis TTLs. Two DELETEs reclaim everything: ON DELETE CASCADE removes
comments and views with their update, and inbox rows with their message body.

Reads must still filter `expires_at > now`; the sweeper only reclaims space.
"""
import asyncio
import contextlib
import time
from typing import Optional

from sqlalchemy import delete

from app.database.db import SessionLocal
from app.database.models import MessageBody, Update
from app.log import logger

SWEEP_INTERVAL_SECONDS = 60
_task: Optional[asyncio.Task] = None


async def sweep_once() -> dict[str, int]:
    now = int(time.time())
    async with SessionLocal() as db:
        updates = await db.execute(delete(Update).where(Update.expires_at <= now))
        bodies = await db.execute(delete(MessageBody).where(MessageBody.expires_at <= now))
        await db.commit()
    return {"updates": updates.rowcount or 0, "message_bodies": bodies.rowcount or 0}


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