"""
All SQL for buffered messages: one row per recipient in `messages`.

A send is idempotent per (recipient, sender, messageId). A sender may hold at
most MAX_PENDING_PER_PAIR undelivered (unacked, unexpired) messages per
recipient -- 50 to A, 50 to B, 50 to C -- so one inbox can never be flooded,
while a busy chat with many contacts is unaffected. Downloading is a pure
read: rows stay until the recipient acks them by messageId, so an interrupted
download never loses a batch. Unacked rows are reclaimed by the sweeper after
their 7-day TTL.
"""
import time

from fastapi import HTTPException, status
from sqlalchemy import delete, func, insert, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import Message as MessageRow
from app.models.messages import MessageEmit

MAX_PENDING_PER_PAIR = 50


async def _lock_pair_inbox(db: AsyncSession, recipient_id: str, sender_id: str) -> None:
    """Serialise sends into one (recipient, sender) inbox.

    A transaction-scoped Postgres advisory lock: two concurrent sends for the
    same pair queue up, so each observes the other's insert when it counts.
    Released when the surrounding transaction ends.
    """
    await db.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:pair))"),
        {"pair": f"messages:{recipient_id}:{sender_id}"},
    )


async def store_message(
    db: AsyncSession,
    *,
    recipient_id: str,
    sender_id: str,
    username: str,
    avatar: str | None,
    message_id: int,
    message: str,
    timestamp: int,
    server_id: str,
    expires_at: int,
) -> bool:
    """Persist one buffered message. Returns False on a resend duplicate.

    Raises 429 when this sender already holds MAX_PENDING_PER_PAIR
    undelivered messages for this recipient. The pair's pending rows are
    serialised with a transaction-scoped advisory lock so two concurrent
    sends cannot both observe a just-below-cap count and overshoot it.
    """
    # Idempotent resend first: a duplicate is a no-op even when the inbox
    # from this sender is at the cap.
    duplicate = await db.execute(
        select(MessageRow.seq).where(
            MessageRow.recipient_id == recipient_id,
            MessageRow.sender_id == sender_id,
            MessageRow.message_id == message_id,
        )
    )
    if duplicate.first() is not None:
        return False

    await _lock_pair_inbox(db, recipient_id, sender_id)
    pending = (
        await db.execute(
            select(func.count()).select_from(MessageRow).where(
                MessageRow.recipient_id == recipient_id,
                MessageRow.sender_id == sender_id,
                MessageRow.expires_at > int(time.time()),
            )
        )
    ).scalar_one()
    if pending >= MAX_PENDING_PER_PAIR:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="The recipient's inbox from you is full; wait for them to download and ack",
        )

    try:
        await db.execute(
            insert(MessageRow).values(
                recipient_id=recipient_id,
                sender_id=sender_id,
                username=username,
                avatar=avatar,
                message_id=message_id,
                message=message,
                timestamp=timestamp,
                server_id=server_id,
                expires_at=expires_at,
            )
        )
        await db.commit()
        return True
    except IntegrityError:
        # The unique (recipient, sender, messageId) triple already exists:
        # the client re-sent a message we hold, so this call is a no-op.
        await db.rollback()
        return False


async def fetch_messages(db: AsyncSession, user_id: str) -> list[MessageEmit]:
    """Everything unexpired in this user's inbox, oldest first.

    A pure read: nothing is deleted here, so a client that loses the response
    can simply download again. Duplicate emission until ack is expected;
    clients deduplicate by messageId.
    """
    now = int(time.time())
    rows = (
        await db.scalars(
            select(MessageRow)
            .where(
                MessageRow.recipient_id == user_id,
                MessageRow.expires_at > now,
            )
            .order_by(MessageRow.seq)
        )
    ).all()
    return [
        MessageEmit(
            recipient_id=row.recipient_id,
            username=row.username,
            avatar=row.avatar,
            sender_id=row.sender_id,
            messageId=row.message_id,
            message=row.message,
            timestamp=row.timestamp,
            serverId=row.server_id,
        )
        for row in rows
    ]


async def ack_messages(db: AsyncSession, user_id: str, message_ids: list[int]) -> int:
    """Delete the caller's rows whose message_id is in the list.

    Returns the number of rows removed. Unknown or already-acked ids simply
    match nothing. Scoped by recipient: a user can never ack another user's
    messages.
    """
    if not message_ids:
        return 0
    result = await db.execute(
        delete(MessageRow).where(
            MessageRow.recipient_id == user_id,
            MessageRow.message_id.in_(message_ids),
        )
    )
    await db.commit()
    return result.rowcount or 0
