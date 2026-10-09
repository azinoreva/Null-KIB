"""
All SQL for buffered messages (replaces Redis #10 + #11).

One MessageBody per message, one Inbox row per recipient. Portable SQL only:
DELETE ... RETURNING needs SQLite 3.35+ (any current Python build) and works
on Postgres.
"""
import time
from typing import Iterable, Iterator
from uuid import uuid4

from sqlalchemy import delete, exists, insert, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import Inbox, MessageBody


CHUNK = 500


def _chunks(items: list, size: int = CHUNK) -> Iterator[list]:
    for i in range(0, len(items), size):
        yield items[i : i + size]


async def _existing_recipients(
    db: AsyncSession, message_id: str, recipient_ids: list[str]
) -> set[str]:
    found: set[str] = set()
    for chunk in _chunks(recipient_ids):
        rows = await db.execute(
            select(Inbox.recipient_id).where(
                Inbox.message_id == message_id, Inbox.recipient_id.in_(chunk)
            )
        )
        found.update(r for (r,) in rows)
    return found


async def store_message(
    db: AsyncSession,
    message_id: str,
    payload: str,
    recipient_ids: Iterable[str],
    expires_at: int,
) -> int:
    """
    Persist one body and an inbox row for each recipient, in one transaction.

    Idempotent per (recipient, message_id): a recipient who already holds this
    message is skipped, which matches the old Redis SET overwrite being
    harmless. Returns how many new inbox rows were written.
    """
    unique = list(dict.fromkeys(recipient_ids))
    if not unique:
        return 0

    for attempt in (1, 2):
        try:
            existing = await _existing_recipients(db, message_id, unique)
            fresh = [r for r in unique if r not in existing]
            if not fresh:
                return 0

            body_id = str(uuid4())
            await db.execute(
                insert(MessageBody).values(
                    body_id=body_id, payload=payload, expires_at=expires_at
                )
            )
            for chunk in _chunks(fresh):
                await db.execute(
                    insert(Inbox),
                    [
                        {"recipient_id": r, "message_id": message_id, "body_id": body_id}
                        for r in chunk
                    ],
                )
            await db.commit()
            return len(fresh)
        except IntegrityError:
            # A concurrent duplicate won the race between our check and insert.
            # The retry's pre-check will see their rows and skip them.
            await db.rollback()
            if attempt == 2:
                raise
    return 0  # unreachable


async def pending_payloads(db: AsyncSession, user_id: str) -> list[str]:
    """Every unexpired payload held for this user, oldest arrival first."""
    now = int(time.time())
    rows = await db.execute(
        select(MessageBody.payload)
        .join(Inbox, Inbox.body_id == MessageBody.body_id)
        .where(Inbox.recipient_id == user_id, MessageBody.expires_at > now)
        .order_by(Inbox.seq)
    )
    return [payload for (payload,) in rows]


async def ack_messages(db: AsyncSession, user_id: str, message_ids: list[str]) -> int:
    """
    Remove this user's inbox rows, then any body nobody references any more.

    Scoped by recipient_id, so one user can never ack another's messages.
    Returns the number of inbox rows deleted.
    """
    ids = list(dict.fromkeys(message_ids))
    if not ids:
        return 0

    deleted = 0
    body_ids: set[str] = set()
    for chunk in _chunks(ids):
        result = await db.execute(
            delete(Inbox)
            .where(Inbox.recipient_id == user_id, Inbox.message_id.in_(chunk))
            .returning(Inbox.body_id)
        )
        rows = result.all()
        deleted += len(rows)
        body_ids.update(body_id for (body_id,) in rows)

    # Safe from races: inbox rows for a body are only ever created in the same
    # transaction that creates the body, so a body cannot gain recipients later.
    for chunk in _chunks(list(body_ids)):
        await db.execute(
            delete(MessageBody).where(
                MessageBody.body_id.in_(chunk),
                ~exists().where(Inbox.body_id == MessageBody.body_id),
            )
        )
    await db.commit()
    return deleted