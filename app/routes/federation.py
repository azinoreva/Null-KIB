from __future__ import annotations

import asyncio
import os

from fastapi import APIRouter, Depends, HTTPException, WebSocket, WebSocketDisconnect
from pydantic import ValidationError
from redis.asyncio import Redis

from app.log import logger
from app.models.federation import FederationEnvelope, ServerList
from app.models.link import LinkCall, LinkResponse
from app.routes.message import admit_connection, deliver_inbound
from app.utility._redis import get_redis_client
from app.utility.config import settings
from app.utility import link as link_util
from app.utility import peers
from app.utility.link_keys import link_public_key_b64, sign_hex

router = APIRouter(prefix="/federation", tags=["federation"])

# A peer that opens a socket has to prove itself with a real link call quickly,
# otherwise the endpoint is an unauthenticated socket-registration service.
HANDSHAKE_TIMEOUT_SECONDS = 10

# RateLimitMiddleware skips non-HTTP scopes, so websocket admission has to be
# enforced here. Deliberately its own key: peer sockets and user sockets are
# different populations and should not eat one another's budget.
WS_ADMISSION_KEY = "federation:ws:admission"

# Admission budget for inbound link sockets, from the environment like the
# user-facing websocket's caps. This is a rate (opens per window), not a
# concurrency cap: peer links are bounded by the peer count and a fresh dial
# already replaces a peer's stale socket.
FEDERATION_WS_ADMISSION_LIMIT = int(
    os.environ.get("FEDERATION_WS_ADMISSION_LIMIT", "1000")
)


# ---------------------------------------------------------------------------
# Link handshake
# ---------------------------------------------------------------------------


async def _accept_link_call(call: LinkCall, redis: Redis, dialled: bool) -> None:
    """
    Shared verification of a link call for both transports.

    `dialled` (a websocket hello) compares against the *dialing* peer's
    pending token — the token a coordinator link minted for it. An HTTP link
    call compares against our own pending token, because the connecting
    server minted it under our id.
    """
    if dialled:
        pending, coordinator_key = await link_util.coordinator_pending_token(
            call.serverId
        )
    else:
        pending, _ = await link_util.coordinator_pending_token()
        coordinator_key = None
    await link_util.admit_link_call(call, pending, coordinator_key)


async def _pin_caller(call: LinkCall, redis: Redis) -> str:
    """Pin the caller's id + url + key. The URL comes from the coordinator's
    server list so we can dial them back and fall back to REST later."""
    peer_url = await link_util.peer_url_from_directory(call.serverId)
    await peers.pin_peer(call.serverId, peer_url, call.publicKey)
    return peer_url


def _link_response() -> LinkResponse:
    if not settings.server_public_url:
        raise HTTPException(
            status_code=500,
            detail="SERVER_PUBLIC_URL is not configured",
        )
    return LinkResponse(
        serverId=settings.server_id,
        publicKey=link_public_key_b64(),
        serverUrl=settings.server_public_url,
    )


@router.get("/servers", response_model=ServerList)
async def federation_servers(redis: Redis = Depends(get_redis_client)):
    """
    Public directory: who this server has linked with and how to verify them.

    Unauthenticated on purpose, since the coordinator's server list has to be
    able to read it. It only ever exposes ids, base URLs and public keys, and
    it is rate limited in `app/rules.py`.
    """
    return {"servers": await peers.list_peers(redis)}


@router.post("/link", response_model=LinkResponse)
async def accept_link(
    call: LinkCall,
    redis: Redis = Depends(get_redis_client),
):
    """
    The one endpoint the connection flow needs from a peer.

    A connecting server arrives with the coordinator-minted token and a
    signature over it. Checks run in order: the token is still the one the
    coordinator holds for us, then the signature must verify with the public
    key in the request. Only then is the caller pinned, our identity is
    handed back so they can do the same for us, and — as the connecting side
    of the link — we open the websocket they will receive their dial on.
    """
    try:
        await _accept_link_call(call, redis, dialled=False)
        peer_url = await _pin_caller(call, redis)
    except link_util.LinkRejected as exc:
        logger.warning("Rejected link from %s: %s", call.serverId, exc)
        raise HTTPException(status_code=401, detail="Link rejected")

    answer = _link_response()
    asyncio.create_task(_answer_with_dial(call.serverId, peer_url, call.token))
    return answer


async def _answer_with_dial(caller_server_id: str, caller_url: str, token: str) -> None:
    """
    Post-link dial back to the connecting server.

    Both servers hold the same token, so the hello reuses it signed with our
    link key; the peer verifies it against the coordinator slot for us the
    same way this endpoint verified their call. Failure is logged and left
    alone: the initiator still has the REST fallback, and the outbox sweeper
    will re-request links later.
    """
    hello = LinkCall(
        serverId=settings.server_id,
        token=token,
        signature=sign_hex(token.encode("utf-8")),
        publicKey=link_public_key_b64(),
    ).model_dump_json()
    try:
        await peers.open_link_socket(caller_server_id, caller_url, hello)
    except Exception as exc:
        logger.warning("Could not dial %s after link: %s", caller_server_id, exc)


# ---------------------------------------------------------------------------
# Link websocket
# ---------------------------------------------------------------------------


async def _deliver_link_frame(envelope_text: str, sender_id: str) -> None:
    """
    One message frame on an authenticated link socket.

    The handshake already pinned the peer and bound the socket to them, so
    per-frame verification is just the sender id matching the link. Anything
    else is logged and dropped, not fatal: the link stays up.
    """
    try:
        envelope = FederationEnvelope.model_validate_json(envelope_text)
    except ValidationError:
        logger.warning("Malformed federated frame from %s dropped", sender_id)
        return
    if envelope.senderId != sender_id:
        logger.warning("Frame from %s claims sender %s, dropped", sender_id, envelope.senderId)
        return
    try:
        await deliver_inbound(envelope.message, envelope.recipients, get_redis_client())
    except Exception as exc:
        logger.warning("Delivering frame from %s failed: %s", sender_id, exc)


@router.websocket("/ws")
async def federation_websocket(websocket: WebSocket):
    """
    The link flow over a socket instead of over HTTP.

    Deliberately not bolted onto the user-facing `/api/messages/ws`: that one
    is a per-user lease keyed on a user JWT, this one is server-to-server with
    an entirely different trust model. The first frame is the `LinkCall`
    (token + signature) instead of a message envelope; once it checks out the
    link is registered so either side can push, and every later frame is an
    authenticated `FederationEnvelope`.

    No keepalive is sent from either end, so the socket ends when traffic
    stops. The receive timeout mirrors the sweeper's idle clock and only
    exists to reclaim a socket whose peer vanished without closing.
    """
    redis: Redis = get_redis_client()
    sender_hint = websocket.headers.get("x-federation-sender", "")

    # Admission cap, same sliding-window pattern as the user-facing websocket.
    if not await admit_connection(redis, key=WS_ADMISSION_KEY, limit=FEDERATION_WS_ADMISSION_LIMIT):
        await websocket.close(code=1013, reason="Connection rate limited")
        return

    await websocket.accept()
    call: LinkCall | None = None
    try:
        raw = await asyncio.wait_for(
            websocket.receive_text(), timeout=HANDSHAKE_TIMEOUT_SECONDS
        )
        call = LinkCall.model_validate_json(raw)
    except Exception:
        await websocket.close(code=1008, reason="No authenticated link frame")
        return

    if sender_hint and call is not None and call.serverId != sender_hint:
        await websocket.close(code=1008, reason="Sender does not match hello")
        return

    if call is None:
        await websocket.close(code=1008, reason="Malformed link frame")
        return

    try:
        await _accept_link_call(call, redis, dialled=True)
        await _pin_caller(call, redis)
    except link_util.LinkRejected as exc:
        logger.warning("Rejected websocket link from %s: %s", call.serverId, exc)
        await websocket.close(code=1008, reason="Link authentication failed")
        return

    # From here the peer's socket is this server's live link to them, which is
    # exactly what the connecting initiator is waiting for.
    socket = await peers.attach_inbound_socket(call.serverId, websocket)
    try:
        await websocket.send_text(_link_response().model_dump_json())
    except Exception:
        await peers.drop_socket(call.serverId)
        return

    idle_timeout = settings.s2s_ws_idle_seconds + 30
    try:
        while True:
            raw = await asyncio.wait_for(websocket.receive_text(), timeout=idle_timeout)
            await _deliver_link_frame(raw, call.serverId)
    except (asyncio.TimeoutError, WebSocketDisconnect):
        pass
    except Exception as exc:
        logger.warning("Federation websocket error: %s", exc)
    finally:
        await peers.drop_socket(call.serverId)
        try:
            await websocket.close()
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Frame pump for sockets this process dialled outbound
# ---------------------------------------------------------------------------


async def handle_remote_frame(raw: str, server_id: str) -> None:
    """
    Envelope frames arriving over an outbound link socket, pumped here by
    `peers.set_inbound_handler` (wired up in main.py). Same socket-bound
    identity check as the server-side route.
    """
    await _deliver_link_frame(raw, server_id)
