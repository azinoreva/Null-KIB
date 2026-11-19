import time

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.models import ContactDrop
from app.utility.config import settings


def _expiry(expires_in: int) -> int:
    return int(time.time() + int(expires_in))


def _drop_to_doc(row: ContactDrop) -> dict:
    return {
        # The client has always read the sender id as `contact_id`; keep both
        # names so released builds and newer ones can parse the same card.
        "contact_id": row.sender_id,
        "sender_id": row.sender_id,
        # The sender needs a server to route the reply card back through this
        # drop came from. The drop lives on this server, so that is us.
        "servers": [{"server_id": settings.server_id}],
        "nickname": row.nickname,
        "title": row.title,
        "bio": row.bio,
        "public_key": row.public_key,
        "avatar": row.avatar,
        "date_created": row.date_created,
    }


async def save_contact_drop(
    db: AsyncSession,
    recipient_id: str,
    sender_id: str,
    contact_doc: dict,
    expires_in: int,
) -> None:
    """Insert or overwrite the sender's dropped contact for a recipient.

    The write is a Postgres upsert on the unique (recipient_id, sender_id)
    pair: two concurrent drops from the same sender queue on the row lock and
    the second one updates in place, instead of racing a delete+insert and
    dying on the unique constraint. Expired drops from other senders are
    purged in the same transaction so an inbox never accumulates stale rows.
    """
    now = int(time.time())

    await db.execute(
        delete(ContactDrop).where(
            ContactDrop.recipient_id == recipient_id,
            ContactDrop.expires_at <= now,
        )
    )
    await db.execute(
        pg_insert(ContactDrop)
        .values(
            recipient_id=recipient_id,
            sender_id=sender_id,
            nickname=contact_doc["nickname"],
            title=contact_doc["title"],
            bio=contact_doc["bio"],
            public_key=contact_doc["public_key"],
            avatar=contact_doc.get("avatar"),
            date_created=now,
            expires_at=_expiry(expires_in),
        )
        .on_conflict_do_update(
            index_elements=["recipient_id", "sender_id"],
            set_={
                "nickname": contact_doc["nickname"],
                "title": contact_doc["title"],
                "bio": contact_doc["bio"],
                "public_key": contact_doc["public_key"],
                "avatar": contact_doc.get("avatar"),
                "date_created": now,
                "expires_at": _expiry(expires_in),
            },
        )
    )
    await db.commit()


async def pop_contact_drops(db: AsyncSession, recipient_id: str) -> list[dict]:
    """Return the recipient's live contacts and clear the inbox atomically.

    The read and the clear are one DELETE ... RETURNING statement: a second
    concurrent pop blocks on the deleted rows' locks, then finds nothing, so
    a contact is delivered exactly once even with racing requests. Expired
    rows are not returned (the sweeper reclaims them).
    """
    result = await db.execute(
        delete(ContactDrop)
        .where(
            ContactDrop.recipient_id == recipient_id,
            ContactDrop.expires_at > int(time.time()),
        )
        .returning(ContactDrop)
    )
    # RETURNING has no ORDER BY; restore oldest-first delivery explicitly.
    rows = sorted(result.scalars().all(), key=lambda row: row.id)
    await db.commit()
    return [_drop_to_doc(row) for row in rows]


async def purge_expired_drops(db: AsyncSession) -> int:
    """Delete every contact drop past its expiry. Returns rows removed.

    Reads also filter on expiry, so expired rows are never delivered; this
    keeps inboxes that are never fetched from growing without bound.
    """
    result = await db.execute(
        delete(ContactDrop).where(ContactDrop.expires_at <= int(time.time()))
    )
    await db.commit()
    return result.rowcount or 0

