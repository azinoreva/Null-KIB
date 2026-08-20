# app/routers/messages.py
import json
import uuid
from time import time

from fastapi import APIRouter, Depends, HTTPException, Request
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

MESSAGE_TTL_SECONDS = 60 * 60 * 24  # how long a message is kept in Redis for replay/lookup


def channel_for(user_id: str) -> str:
    return f"messages:{user_id}"


@router.post("/message", response_model=MessageEmit)
async def emit_message(
    message: Message,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    emit = MessageEmit(
        recipient_id=message.recipient_id,
        messageId=message.messageId,
        logicalId=str(uuid.uuid4()),
        messageType=message.messageType,
        message=message.message,
        userName=message.userName,
        messageOrder=message.messageOrder,
        nonce=message.nonce,
        timestamp=time(),
        protocolVersion=protocol_version,
        serverId=server_id,
        senderSequence=message.senderSequence,
    )

    payload = emit.model_dump_json()

    # Temporary storage, keyed by recipient + messageId, so it can be looked up / replayed
    await redis.set(
        f"message:{message.recipient_id}:{message.messageId}",
        payload,
        ex=MESSAGE_TTL_SECONDS,
    )

    # Publish to that recipient's channel only
    sent = await redis.publish(channel_for(message.recipient_id), payload)

    if sent >= 1:
        return emit
    else:
        # No active subscribers — message is still saved in Redis above, so this
        # isn't necessarily an error, just "nobody was listening right now".
        return emit


@router.get("/subscribe/{user_id}")
async def subscribe(
    user_id: str,
    request: Request,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client),
):
    # Only let a user subscribe to their own channel
    if user["sub"] != user_id:
        raise HTTPException(status_code=HTTP_403_FORBIDDEN, detail="Not authorized for this channel")

    pubsub = redis.pubsub()
    await pubsub.subscribe(channel_for(user_id))

    async def event_generator():
        try:
            while True:
                if await request.is_disconnected():
                    break

                message = await pubsub.get_message(ignore_subscribe_messages=True, timeout=15.0)
                if message is not None:
                    data = message["data"]
                    if isinstance(data, bytes):
                        data = data.decode("utf-8")
                    yield f"event: message\ndata: {data}\n\n"
                else:
                    # keep the connection alive through proxies/load balancers
                    yield ": keepalive\n\n"
        finally:
            await pubsub.unsubscribe(channel_for(user_id))
            await pubsub.close()

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",  # disables nginx buffering for SSE
        },
    )