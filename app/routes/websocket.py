import os
import json
import asyncio
import time
from uuid import uuid4
from app.utility.auth import require_jwe_auth_ws
from app.log import logger
from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect, HTTPException, status
from pydantic import BaseModel
from app.utility._redis import get_redis_client
from redis.asyncio import Redis

router = APIRouter(prefix="", tags=["websocket"])


class TunnelManager:
    """Manages active live memory links (WebSockets) for real-time packet tunneling."""
    def __init__(self):
        # Maps cryptographic public_key/id -> Active WebSocket instance
        self.live_connections: dict[str, WebSocket] = {}
        # Holds references to background cleanup tasks so they aren't garbage
        # collected mid-flight and so we can observe/log failures.
        self._background_tasks: set[asyncio.Task] = set()

    async def register(self, user_id: str, websocket: WebSocket, redis: Redis):
        logger.info("Registering websocket for user %s", user_id)

        # Enforce one WebSocket per user — close any existing connection
        old_ws = self.live_connections.get(user_id)
        if old_ws is not None:
            logger.info("Closing existing websocket for user %s", user_id)
            try:
                await old_ws.close(code=status.WS_1008_POLICY_VIOLATION, reason="Replaced by new connection")
            except Exception:
                pass  # Already dead — nothing to clean up

        await websocket.accept()
        self.live_connections[user_id] = websocket
        # Seed immediate presence state in Redis
        await redis.set(f"presence:{user_id}", "online", ex=60)
        logger.info("User %s registered and presence set in redis", user_id)

    def deregister(self, user_id: str, redis: Redis):
        logger.info("Deregistering websocket for user %s", user_id)
        if user_id in self.live_connections:
            del self.live_connections[user_id]
        # Clean up memory state via background task so it doesn't block the
        # connection thread. Keep a reference and log failures instead of
        # letting them disappear silently.
        task = asyncio.create_task(self._safe_delete_presence(user_id, redis))
        self._background_tasks.add(task)
        task.add_done_callback(self._background_tasks.discard)

    async def _safe_delete_presence(self, user_id: str, redis: Redis):
        try:
            await redis.delete(f"presence:{user_id}")
        except Exception as exc:
            # Don't let a Redis hiccup during cleanup raise into the void.
            logger.exception("[TunnelManager] failed to clear presence for %s: %s", user_id, exc)

    async def route_live_packet(self, target_id: str, payload: dict) -> bool:
        """Attempts an instantaneous memory injection to an active socket."""
        if target_id in self.live_connections:
            try:
                websocket = self.live_connections[target_id]
                await websocket.send_json(payload)
                logger.info("Routed live packet to %s", target_id)
                return True
            except Exception:
                # Socket died abruptly before we could send
                logger.exception("Failed to route live packet to %s", target_id)
                return False
        return False

manager = TunnelManager()

# -------------------------------------------------------------------------
# DATA ARCHITECTURE (SCHEMAS)
# -------------------------------------------------------------------------
class BufferPayload(BaseModel):
    recipient_id: str
    encrypted_payload: dict
    payload_hash: str

class HeartbeatPayload(BaseModel):
    user_id: str

# -------------------------------------------------------------------------
# ROUTE A: THE REAL-TIME TUNNEL (WEBSOCKETS)
# -------------------------------------------------------------------------
@router.websocket("/tunnel")
async def websocket_tunnel_endpoint(
    websocket: WebSocket,
    token_payload: dict = Depends(require_jwe_auth_ws),
    redis = Depends(get_redis_client),
    ):
    """
    Long-lived protocol pipe. Validates credentials, flushes historical queue,
    and maintains the persistent socket line.

    NOTE: auth is via require_jwe_auth_ws (query-param token), not
    require_jwe_auth (Authorization header). React Native's WebSocket
    implementation, and browsers, cannot reliably set custom headers on
    a WS handshake -- so the token travels as ?token=... instead. See
    ws_auth.py for the full rationale and the logging/short-expiry
    tradeoffs that come with putting a token in a query string.

    NOTE: require_jwe_auth_ws returns the raw JWT payload dict, e.g.
    {"sub": "...", "iat": ..., "exp": ...} -- NOT just the user id.
    We pull "sub" out here explicitly.

    NOTE: the user identity is taken ONLY from the validated token,
    not from any client-supplied path value. There is intentionally
    no {user_id} path segment -- accepting a caller-supplied id here would
    let one authenticated user impersonate another user's tunnel just by
    changing the URL.
    """
    logger.info("Incoming websocket connection request from token subject: %s", token_payload.get("sub"))
    user_id = token_payload.get("sub")
    if not user_id:
        # require_jwe_auth_ws already guarantees "sub" is present (it raises
        # 401 otherwise), but we don't trust that blindly across files --
        # if that invariant ever changes, fail closed instead of using
        # None as a dict key everywhere below.
        await websocket.close(code=status.WS_1008_POLICY_VIOLATION)
        return

    await manager.register(user_id, websocket, redis)
    logger.info("Websocket accepted for user %s", user_id)
    try:
        # Step 1: Immediate Catch-Up Delta Flush
        # Check if any messages accumulated in the temporary Redis drop-box while offline
        message_ids = await redis.smembers(f"queue:{user_id}")

        for msg_id in message_ids:
            meta_raw = await redis.get(f"message:meta:{msg_id}")
            payload = await redis.get(f"message:payload:{msg_id}")

            sync_frame = {
                "message_id": msg_id,
                "meta": json.loads(meta_raw) if meta_raw else None,
                "encrypted_payload": json.loads(payload) if payload else None,  # Parse as dict, becomes None if > 24 hours expired
                "status": "delivered" if payload else "expired"
            }

            # Pipe frame to client and instantly pop from the server stack.
            # If the send fails partway through the flush (e.g. client
            # disconnected mid-flush), don't mark/remove it as delivered --
            # leave it queued so the client gets it on the next connect.
            try:
                await websocket.send_json(sync_frame)
            except Exception:
                logger.exception("Failed while flushing queued message %s to user %s", msg_id, user_id)
                break

            await redis.srem(f"queue:{user_id}", msg_id)
            if not payload:
                # If payload expired, the metadata tracking can now be safely reaped
                await redis.delete(f"message:meta:{msg_id}")

        # Step 2: Continuous Traffic Keep-Alive Loop
        while True:
            # Keep socket hot, wait for inbound client events or text frames
            data = await websocket.receive_text()
            packet = json.loads(data)

            # Client can use the active WebSocket line to refresh its own presence
            logger.debug("Received packet from %s: %s", user_id, packet)

            if packet.get("type") == "idg":
                await redis.set(f"presence:{user_id}", "online", ex=60)
                logger.info("Heartbeat received from %s", user_id)

    except WebSocketDisconnect:
        logger.info("WebsocketDisconnect for user %s", user_id)
        manager.deregister(user_id, redis)
