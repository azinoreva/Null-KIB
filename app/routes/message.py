from time import time
from typing import Annotated, List

from fastapi import APIRouter, Body, Depends
from sqlalchemy.ext.asyncio import AsyncSession

from app.database.db import get_db
from app.database.message_store import ack_messages, fetch_messages, store_message
from app.models.messages import Message, MessageEmit
from app.utility.auth import require_jwe_auth
from app.utility.config import settings

DB_MESSAGE_TTL_SECONDS = 60 * 60 * 24 * 7

router = APIRouter(prefix="", tags=["messages"])


@router.post("/message", response_model=dict)
async def send_message(
    message: Message,
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    """Buffer one message for its recipient. A resend with the same
    (recipient, sender, messageId) is a no-op."""
    now = int(time())
    emit = MessageEmit(
        recipient_id=message.recipient_id,
        username=message.username,
        avatar=message.avatar,
        sender_id=user["sub"],
        messageId=message.messageId,
        message=message.message,
        timestamp=now,
        serverId=settings.server_id,
    )
    await store_message(
        db,
        recipient_id=emit.recipient_id,
        sender_id=emit.sender_id,
        username=emit.username,
        avatar=emit.avatar,
        message_id=emit.messageId,
        message=emit.message,
        timestamp=emit.timestamp,
        server_id=emit.serverId,
        expires_at=now + DB_MESSAGE_TTL_SECONDS,
    )
    return {"messageId": emit.messageId, "timestamp": emit.timestamp}


@router.get("/messages", response_model=list[MessageEmit])
async def download_messages(
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    """Everything unexpired in the caller's inbox, oldest first.

    A pure read: rows stay until acked, so redownloading after an interrupted
    fetch replays the same batch. Clients deduplicate by messageId.
    """
    return await fetch_messages(db, user["sub"])


@router.post("/messages/ack", response_model=dict)
async def acknowledge_messages(
    message_ids: Annotated[List[int], Body(max_length=100)],
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    """Acknowledge receipt by deleting the caller's rows for these messageIds.

    Body: a bare JSON array of up to 100 messageIds. Ack only after persisting
    locally; unknown or already-acked ids match nothing.
    """
    deleted = await ack_messages(db, user["sub"], message_ids)
    return {"deleted": deleted}
