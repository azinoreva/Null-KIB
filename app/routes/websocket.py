import os
import json
import asyncio
import time
from uuid import uuid4
from app.utility.auth import require_jwe_auth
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

    async def register(self, user_id: str, websocket: WebSocket, redis: Redis):
        await websocket.accept()
        self.live_connections[user_id] = websocket
        # Seed immediate presence state in Redis
        await redis.set(f"presence:{user_id}", "online", ex=60)

    def deregister(self, user_id: str, redis: Redis):
        if user_id in self.live_connections:
            del self.live_connections[user_id]
        # Clean up memory state via background thread so it doesn't block the connection thread
        asyncio.create_task(redis.delete(f"presence:{user_id}"))

    async def route_live_packet(self, target_id: str, payload: dict) -> bool:
        """Attempts an instantaneous memory injection to an active socket."""
        if target_id in self.live_connections:
            try:
                websocket = self.live_connections[target_id]
                await websocket.send_json(payload)
                return True
            except Exception:
                # Socket died abruptly before we could send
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
@router.websocket("/tunnel/{user_id}")
async def websocket_tunnel_endpoint(
    websocket: WebSocket, 
    user_id: dict = Depends(require_jwe_auth), 
    redis = Depends(get_redis_client)
    ):

    """
    Long-lived protocol pipe. Validates credentials, flushes historical queue, 
    and maintains the persistent socket line.
    """

    # NOTE: Insert client signature verification hooks here if required
    await manager.register(user_id, websocket, redis)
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
            
            # Pipe frame to client and instantly pop from the server stack
            await websocket.send_json(sync_frame)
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
            if packet.get("type") == "idg":
                await redis.set(f"presence:{user_id}", "online", ex=60)

    except WebSocketDisconnect:
        manager.deregister(user_id, redis)
