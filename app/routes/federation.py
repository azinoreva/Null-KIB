from __future__ import annotations

import asyncio
from time import time

from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect
from redis.asyncio import Redis

from app.log import logger
from app.models.federation import FederationEnvelope, ServerList
from app.routes.message import admit_connection, deliver_inbound
from app.utility._redis import get_redis_client
from app.utility.config import settings
from app.utility.federation_crypto import (
    check_and_record_nonce,
    timestamp_is_fresh,
    verify_envelope,
)
from app.utility.peers import get_peer, list_peers

router = APIRouter(prefix="/federation", tags=["federation"])

# A peer that opens a socket has to prove itself with a real envelope quickly,
# otherwise the endpoint is an unauthenticated socket-registration service.
HANDSHAKE_TIMEOUT_SECONDS = 10

# RateLimitMiddleware skips non-HTTP scopes, so websocket admission has to be
# enforced here. Deliberately its own key: peer sockets and user sockets are
# different populations and should not eat one another's budget.
WS_ADMISSION_KEY = "federation:ws:admission"


async def authenticate_envelope(
    envelope: FederationEnvelope, redis: Redis
) -> None:
    """
    Four checks, all of which have to pass, and all of which fail the same way
    to the caller so nothing leaks about which stage failed.

    The point of the whole exercise is that we trust `senderId` only as far as
    the directory vouches for it: the key that validates the signature comes
    from our cached copy of the directory, never from the request.
    """
    peer = await get_peer(redis, envelope.senderId)
    if peer is None:
        raise HTTPException(status_code=401, detail="Unknown sender")

    now = int(time())
    if not timestamp_is_fresh(envelope.timestamp, now):
        raise HTTPException(status_code=401, detail="Stale envelope")

    if not await check_and_record_nonce(redis, envelope.senderId, envelope.nonce, now):
        raise HTTPException(status_code=401, detail="Replayed envelope")

    if not verify_envelope(envelope, peer.publicKey):
        raise HTTPException(status_code=401, detail="Bad signature")


@router.get("/servers", response_model=ServerList)
async def federation_servers(redis: Redis = Depends(get_redis_client)):
    """
    Public directory: who this server knows about and how to verify them.

    Unauthenticated on purpose, since the separate directory application has
    to be able to read it. It only ever exposes ids, base URLs and public
    keys, and it is rate limited in `app/rules.py`.
    """
    return {"servers": await list_peers(redis)}


@router.post("/messages")
async def receive_federated_message(
    envelope: FederationEnvelope,
    redis: Redis = Depends(get_redis_client),
):
    await authenticate_envelope(envelope, redis)
    delivered = await deliver_inbound(envelope.message, envelope.recipients, redis)
    return {"messageId": envelope.message.messageId, "delivered": delivered}


@router.websocket("/ws")
async def federation_websocket(websocket: WebSocket):
    """
    The same authenticated envelope over a socket instead of over HTTP.

    Deliberately not bolted onto the user-facing `/api/messages/ws`: that one
    is a per-user lease keyed on a user JWT, this one is server-to-server with
    an entirely different trust model.

    No keepalive is sent from either end, so the socket ends when traffic
    stops. The receive timeout mirrors the sender's idle clock and only exists
    to reclaim a socket whose peer vanished without closing.
    """
    redis: Redis = get_redis_client()
    sender_hint = websocket.headers.get("x-federation-sender", "")

    # Admission cap, same sliding-window pattern as the user-facing websocket.
    if not await admit_connection(redis, key=WS_ADMISSION_KEY, limit=1000):
        await websocket.close(code=1013, reason="Connection rate limited")
        return

    await websocket.accept()
    try:
        raw = await asyncio.wait_for(
            websocket.receive_text(), timeout=HANDSHAKE_TIMEOUT_SECONDS
        )
    except Exception:
        await websocket.close(code=1008, reason="No authenticated first frame")
        return

    try:
        envelope = FederationEnvelope.model_validate_json(raw)
    except Exception:
        await websocket.close(code=1008, reason="Malformed envelope")
        return

    if sender_hint and envelope.senderId != sender_hint:
        await websocket.close(code=1008, reason="Sender does not match handshake")
        return

    try:
        await authenticate_envelope(envelope, redis)
    except HTTPException:
        await websocket.close(code=1008, reason="Authentication failed")
        return

    await deliver_inbound(envelope.message, envelope.recipients, redis)

    idle_timeout = settings.s2s_ws_idle_seconds + 30
    try:
        while True:
            raw = await asyncio.wait_for(websocket.receive_text(), timeout=idle_timeout)
            try:
                envelope = FederationEnvelope.model_validate_json(raw)
                await authenticate_envelope(envelope, redis)
                await deliver_inbound(envelope.message, envelope.recipients, redis)
            except HTTPException as exc:
                # A bad frame is dropped, not fatal: the link itself is still
                # authenticated and still worth keeping for the next message.
                logger.warning("Rejected federated frame from %s: %s", sender_hint, exc.detail)
            except Exception as exc:
                logger.warning("Bad federated frame from %s: %s", sender_hint, exc)
    except (asyncio.TimeoutError, WebSocketDisconnect):
        pass
    except Exception as exc:
        logger.warning("Federation websocket error: %s", exc)
    finally:
        try:
            await websocket.close()
        except Exception:
            pass
