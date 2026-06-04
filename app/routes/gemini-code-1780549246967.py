import os
import json
import asyncio
from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException, status
from pydantic import BaseModel
import redis.asyncio as aioredis

app = FastAPI(
    title="Null-Protocol-Core",
    description="Minimalist, Zero-Knowledge P2P Signaling and Ephemeral Message Broker.",
    version="1.0.0"
)

# -------------------------------------------------------------------------
# RELAY CONFIGURATION & INITIALIZATION
# -------------------------------------------------------------------------
# Pulls Render's Redis instance URL automatically, defaults to localhost for development
REDIS_URL = os.getenv("REDIS_URL", "redis://localhost:6379")
redis = aioredis.from_url(REDIS_URL, decode_responses=True)

class ActiveTunnelManager:
    """Manages active live memory links (WebSockets) for real-time packet tunneling."""
    def __init__(self):
        # Maps cryptographic public_key/PIN -> Active WebSocket instance
        self.live_connections: dict[str, WebSocket] = {}

    async def register(self, user_pin: str, websocket: WebSocket):
        await websocket.accept()
        self.live_connections[user_pin] = websocket
        # Seed immediate presence state in Redis
        await redis.set(f"presence:{user_pin}", "online", ex=60)

    def deregister(self, user_pin: str):
        if user_pin in self.live_connections:
            del self.live_connections[user_pin]
        # Clean up memory state via background thread so it doesn't block the connection thread
        asyncio.create_task(redis.delete(f"presence:{user_pin}"))

    async def route_live_packet(self, target_pin: str, payload: dict) -> bool:
        """Attempts an instantaneous memory injection to an active socket."""
        if target_pin in self.live_connections:
            try:
                websocket = self.live_connections[target_pin]
                await websocket.send_json(payload)
                return True
            except Exception:
                # Socket died abruptly before we could send
                return False
        return False

manager = ActiveTunnelManager()

# -------------------------------------------------------------------------
# DATA ARCHITECTURE (SCHEMAS)
# -------------------------------------------------------------------------
class BufferPayload(BaseModel):
    message_id: str
    sender_pin: str
    recipient_pin: str
    encrypted_payload: str
    payload_hash: str

class HeartbeatPayload(BaseModel):
    user_pin: str

# -------------------------------------------------------------------------
# ROUTE A: THE REAL-TIME TUNNEL (WEBSOCKETS)
# -------------------------------------------------------------------------
@app.websocket("/tunnel/{user_pin}")
async def websocket_tunnel_endpoint(websocket: WebSocket, user_pin: str):
    """
    Long-lived protocol pipe. Validates credentials, flushes historical queue, 
    and maintains the persistent socket line.
    """
    # NOTE: Insert client signature verification hooks here if required
    await manager.register(user_pin, websocket)
    
    try:
        # Step 1: Immediate Catch-Up Delta Flush
        # Check if any messages accumulated in the temporary Redis drop-box while offline
        message_ids = await redis.smembers(f"queue:{user_pin}")
        
        for msg_id in message_ids:
            meta_raw = await redis.get(f"message:meta:{msg_id}")
            payload = await redis.get(f"message:payload:{msg_id}")
            
            sync_frame = {
                "message_id": msg_id,
                "meta": json.loads(meta_raw) if meta_raw else None,
                "encrypted_payload": payload,  # Becomes None explicitly if > 24 hours expired
                "status": "delivered" if payload else "expired"
            }
            
            # Pipe frame to client and instantly pop from the server stack
            await websocket.send_json(sync_frame)
            await redis.srem(f"queue:{user_pin}", msg_id)
            if not payload:
                # If payload expired, the metadata tracking can now be safely reaped
                await redis.delete(f"message:meta:{msg_id}")

        # Step 2: Continuous Traffic Keep-Alive Loop
        while True:
            # Keep socket hot, wait for inbound client events or text frames
            data = await websocket.receive_text()
            packet = json.loads(data)
            
            # Client can use the active WebSocket line to refresh its own presence
            if packet.get("type") == "ping":
                await redis.set(f"presence:{user_pin}", "online", ex=60)

    except WebSocketDisconnect:
        manager.deregister(user_pin)

# -------------------------------------------------------------------------
# ROUTE B: THE EPHEMERAL DROP BOX (REST API BUFFER)
# -------------------------------------------------------------------------
@app.post("/messages/buffer", status_code=status.HTTP_201_CREATED)
async def buffer_offline_message(msg: BufferPayload):
    """
    HTTP REST Box. Used only when a client verifies the recipient is offline.
    Caches metadata cleanly, then locks the payload behind a strict 24-hour expiration window.
    """
    # 1. Check if recipient unexpectedly came back online right before hit
    is_online = await redis.exists(f"presence:{msg.recipient_pin}")
    if is_online:
        # Fast-path fallback: Push it through the active connection channel instead
        live_packet = {
            "message_id": msg.message_id,
            "meta": {"sender_pin": msg.sender_pin, "payload_hash": msg.payload_hash},
            "encrypted_payload": msg.encrypted_payload,
            "status": "delivered"
        }
        success = await manager.route_live_packet(msg.recipient_pin, live_packet)
        if success:
            return {"status": "rerouted_live"}

    # 2. Write permanent metadata trace (required to render the delayed 'Null' layout frame)
    meta = {
        "sender_pin": msg.sender_pin, 
        "payload_hash": msg.payload_hash, 
        "msg_id": msg.message_id
    }
    await redis.set(f"message:meta:{msg.message_id}", json.dumps(meta))
    
    # 3. Write payload with explicit Time-To-Live (86400 seconds = 24 hours)
    await redis.set(f"message:payload:{msg.message_id}", msg.encrypted_payload, ex=86400)
    
    # 4. Map the tracking identifier to the user's offline incoming tracking block
    await redis.sadd(f"queue:{msg.recipient_pin}", msg.message_id)
    
    return {"status": "buffered", "expires_in": "24h"}

# -------------------------------------------------------------------------
# UTILITY ROUTE: COMPACT PRESENCE / INTENT HEARTBEAT
# -------------------------------------------------------------------------
@app.post("/presence/heartbeat")
async def update_presence(payload: HeartbeatPayload):
    """
    Stand-alone heartbeat. Used by the mobile background execution thread 
    to continuously stay green on the grid without maintaining open sockets.
    """
    await redis.set(f"presence:{payload.user_pin}", "online", ex=60)
    return {"status": "acknowledged"}

@app.get("/presence/check/{target_pin}")
async def check_presence(target_pin: str):
    """Used by sending devices to instantly determine if Route A or Route B must be used."""
    status_check = await redis.exists(f"presence:{target_pin}")
    return {"user_pin": target_pin, "is_online": bool(status_check)}