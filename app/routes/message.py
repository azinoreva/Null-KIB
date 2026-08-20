# app/routers/messages.py
import uuid
from time import time
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Request, Header
from fastapi.responses import StreamingResponse
from starlette.status import HTTP_403_FORBIDDEN
from redis.asyncio import Redis
import os

from app.models.messages import Message, MessageEmit
from app.utility.auth import require_jwe_auth
from app.utility._redis import get_redis_client

protocol_version = int(os.environ.get("PROTOCOL_VERSION", "1"))
server_id = os.environ.get("SERVER_ID", "1")
router = APIRouter(prefix="", tags=["messages"])

STREAM_MAXLEN = 1000
DB_MESSAGE_TTL_SECONDS = 60 * 60 * 24 * 7  # how long an unpulled message survives in the "db"


def stream_key(user_id: str) -> str:
    return f"stream:messages:{user_id}"


def db_index_key(user_id: str) -> str:
    return f"db:messages:index:{user_id}"


def db_message_key(user_id: str, message_id: str) -> str:
    return f"db:messages:{user_id}:{message_id}"


@router.post("/message", response_model=MessageEmit)
async def emit_message(
    message: Message,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    emit = MessageEmit(
        recipient_ids=message.recipient_ids,
        messageId=str(message.messageId),
        logicalId=str(uuid.uuid4()),
        messageType=message.messageType,
        conversationId=message.conversationId,
        message=message.message,
        messageOrder=message.messageOrder,
        nonce=message.nonce,
        timestamp=time(),
        protocolVersion=protocol_version,
        serverId=server_id,
        senderSequence=message.senderSequence,
    )

    payload = emit.model_dump_json()

    pipe = redis.pipeline()
    for recipient in message.recipient_ids:
        # 1. Real-time transport — for anyone currently subscribed via SSE
        pipe.xadd(
            stream_key(recipient.userId),
            {"payload": payload},
            maxlen=STREAM_MAXLEN,
            approximate=True,
        )
        # 2. Durable "db" copy — for pull/ack, independent of streams
        pipe.set(db_message_key(recipient.userId, emit.messageId), payload, ex=DB_MESSAGE_TTL_SECONDS)
        pipe.sadd(db_index_key(recipient.userId), emit.messageId)
    await pipe.execute()

    return emit


@router.get("/subscribe")
async def subscribe(
    request: Request,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
    last_event_id: Optional[str] = Header(default=None, alias="Last-Event-ID"),
):
    user_id = user["sub"]
    if not user_id:
        raise HTTPException(status_code=401, detail="Unauthorized")
    key = stream_key(user_id)
    last_id = last_event_id or "$"  # "$" = only new messages; a resumed client passes its last id instead

    async def event_generator():
        current_id = last_id
        while True:
            if await request.is_disconnected():
                break

            result = await redis.xread({key: current_id}, block=15000, count=50)

            if not result:
                yield ": keepalive\n\n"
                continue

            for _, entries in result:
                for entry_id, fields in entries:
                    current_id = entry_id
                    payload = fields.get("payload") or fields.get(b"payload")
                    if isinstance(payload, bytes):
                        payload = payload.decode("utf-8")
                    if isinstance(entry_id, bytes):
                        entry_id = entry_id.decode("utf-8")
                    yield f"id: {entry_id}\nevent: message\ndata: {payload}\n\n"

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/messages")
async def pull_messages(
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    """
    Reads from the Redis "db" (SET/index), not from the stream.
    Returns everything currently stored for this user.
    """
    user_id = user["sub"]
    message_ids = await redis.smembers(db_index_key(user_id))
    if not message_ids:
        return []

    message_ids = [mid.decode() if isinstance(mid, bytes) else mid for mid in message_ids]
    keys = [db_message_key(user_id, mid) for mid in message_ids]
    payloads = await redis.mget(keys)

    results = []
    for mid, payload in zip(message_ids, payloads):
        if payload is None:
            continue  # entry expired (TTL) but the id lingered in the index — skip it
        results.append(MessageEmit.model_validate_json(payload))
    return results


@router.post("/messages/ack")
async def ack_messages(
    message_ids: list[str],
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    """
    Client calls this after it has durably saved messages from GET /messages.
    Deletes exactly those message_ids from the db (both the content keys and the index).
    """
    if not message_ids:
        return {"deleted": 0}

    user_id = user["sub"]
    pipe = redis.pipeline()
    for mid in message_ids:
        pipe.delete(db_message_key(user_id, mid))
    pipe.srem(db_index_key(user_id), *message_ids)
    results = await pipe.execute()

    deleted_count = sum(1 for r in results[:-1] if r)  # count of DEL calls that actually removed something
    return {"deleted": deleted_count}