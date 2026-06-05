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

router = APIRouter(prefix="", tags=["messages"])


class ActiveTunnelManager:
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

manager = ActiveTunnelManager()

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

# -------------------------------------------------------------------------
# ROUTE B: THE EPHEMERAL DROP BOX (REST API BUFFER)
# -------------------------------------------------------------------------
@router.post("/messages/buffer", status_code=status.HTTP_201_CREATED)
async def buffer_offline_message(
    msg: BufferPayload,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    """
    HTTP REST Box. Used only when a client verifies the recipient is offline.
    Caches metadata cleanly, then locks the payload behind a strict 24-hour expiration window.
    Maximum of 50 buffered messages per recipient before blocking further messages.
    """
    sender_id = user.get("sub")
    
    # 0. Generate unique message_id: UUID + timestamp
    message_id = f"{uuid4().hex}_{int(time.time() * 1000)}"
    
    # 1. Check buffer limit (max 50 messages per recipient)
    queue_count = await redis.scard(f"queue:{msg.recipient_id}")
    if queue_count >= 50:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Message buffer limit reached (50 messages max). Check /messages/queue/{recipient_id} to see buffered messages and edit one to replace it."
        )

    # 2. Check if recipient unexpectedly came back online right before hit
    is_online = await redis.exists(f"presence:{msg.recipient_id}")
    if is_online:
        # Fast-path fallback: Push it through the active connection channel instead
        live_packet = {
            "message_id": message_id,
            "meta": {"sender_id": sender_id, "payload_hash": msg.payload_hash},
            "encrypted_payload": msg.encrypted_payload,
            "status": "delivered"
        }
        success = await manager.route_live_packet(msg.recipient_id, live_packet)
        if success:
            return {"status": "rerouted_live", "message_id": message_id}

    # 3. Write permanent metadata trace (required to render the delayed 'Null' layout frame)
    meta = {
        "sender_id": sender_id, 
        "payload_hash": msg.payload_hash, 
        "message_id": message_id,
        "timestamp": int(time.time() * 1000)
    }
    await redis.set(f"message:meta:{message_id}", json.dumps(meta))
    
    # 4. Write payload with explicit Time-To-Live (86400 seconds = 24 hours)
    await redis.set(f"message:payload:{message_id}", json.dumps(msg.encrypted_payload), ex=86400)
    
    # 5. Map the tracking identifier to the user's offline incoming tracking block
    await redis.sadd(f"queue:{msg.recipient_id}", message_id)
    
    return {"status": "queued", "message_id": message_id, "expires_in": "24h"}

# -------------------------------------------------------------------------
# UTILITY ROUTE: COMPACT PRESENCE / INTENT HEARTBEAT
# -------------------------------------------------------------------------
@router.post("/presence/heartbeat")
async def update_presence(
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
    ):
    """
    Stand-alone heartbeat. Used by the mobile background execution thread 
    to continuously stay green on the grid without maintaining open sockets.
    """
    user_id = user.get("sub")
    await redis.set(f"presence:{user_id}", "online", ex=60)
    return {"status": "acknowledged"}

# Make this a list of checkable targets not just a single ID, so clients can batch check before deciding to open a socket or not
class PresenceCheckRequest(BaseModel):
    target_ids: list[str]
class Prescence(BaseModel):
    user_id: str
    is_online: bool

class PresenceCheckResponse(BaseModel):
    results: list[Prescence]

# -------------------------------------------------------------------------
# ROUTE C: BUFFER RETRIEVAL (REST API)
# -------------------------------------------------------------------------
class BufferedMessage(BaseModel):
    message_id: str
    sender_id: str
    encrypted_payload: dict
    payload_hash: str
    status: str

class InboxResponse(BaseModel):
    messages: list[BufferedMessage]
    count: int

@router.get("/messages/inbox")
async def get_buffered_messages(
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    """
    Fetch all buffered messages for an offline user.
    Returns all queued messages with metadata and encrypted payloads.
    Messages are cleared from buffer after successful retrieval.
    """
    user_id = user.get("sub")
    
    # Retrieve all message IDs in user's queue
    message_ids = await redis.smembers(f"queue:{user_id}")
    messages = []
    
    for msg_id in message_ids:
        meta_raw = await redis.get(f"message:meta:{msg_id}")
        payload_raw = await redis.get(f"message:payload:{msg_id}")
        
        if meta_raw and payload_raw:
            meta = json.loads(meta_raw)
            payload = json.loads(payload_raw)
            
            messages.append(BufferedMessage(
                message_id=msg_id,
                sender_id=meta.get("sender_id"),
                encrypted_payload=payload,
                payload_hash=meta.get("payload_hash"),
                status="queued"
            ))
            
            # Clear from buffer after successful retrieval
            await redis.srem(f"queue:{user_id}", msg_id)
            await redis.delete(f"message:meta:{msg_id}")
            await redis.delete(f"message:payload:{msg_id}")
        else:
            # Message expired, remove stale entry
            await redis.srem(f"queue:{user_id}", msg_id)
    
    return InboxResponse(messages=messages, count=len(messages))

@router.post("/presence/check")
async def check_presence_batch(
    request: PresenceCheckRequest,
    user: dict = Depends(require_jwe_auth), 
    redis: Redis = Depends(get_redis_client)):
    """Used by sending devices to instantly determine if Route A or Route B must be used."""
    results = []
    for target_id in request.target_ids:
        status_check = await redis.exists(f"presence:{target_id}")
        results.append(Prescence(user_id=target_id, is_online=bool(status_check)))
    return PresenceCheckResponse(results=results)

# -------------------------------------------------------------------------
# ROUTE D: QUEUE MANAGEMENT (VIEW & EDIT)
# -------------------------------------------------------------------------
class QueuedMessageInfo(BaseModel):
    message_id: str
    sender_id: str
    timestamp: int
    payload_hash: str
    position: int

class QueueCheckResponse(BaseModel):
    recipient_id: str
    messages: list[QueuedMessageInfo]
    total_count: int
    can_add: bool

@router.get("/messages/queue/{recipient_id}")
async def check_message_queue(
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    """
    Check all messages currently buffered for a recipient.
    Useful for clients to see queue status before attempting to add new messages.
    """
    recipient_id = user.get("sub")
    # Retrieve all message IDs in the queue
    message_ids = await redis.smembers(f"queue:{recipient_id}")
    messages = []
    
    # Fetch metadata for each message and sort by timestamp
    msg_data = []
    for msg_id in message_ids:
        meta_raw = await redis.get(f"message:meta:{msg_id}")
        if meta_raw:
            meta = json.loads(meta_raw)
            msg_data.append((msg_id, meta))
    
    # Sort by timestamp (oldest first)
    msg_data.sort(key=lambda x: x[1].get("timestamp", 0))
    
    for position, (msg_id, meta) in enumerate(msg_data):
        messages.append(QueuedMessageInfo(
            message_id=msg_id,
            sender_id=meta.get("sender_id"),
            timestamp=meta.get("timestamp", 0),
            payload_hash=meta.get("payload_hash"),
            position=position + 1
        ))
    
    return QueueCheckResponse(
        recipient_id=recipient_id,
        messages=messages,
        total_count=len(messages),
        can_add=len(messages) < 50
    )

class EditMessagePayload(BaseModel):
    encrypted_payload: dict
    payload_hash: str

@router.put("/messages/{message_id}")
async def edit_buffered_message(
    message_id: str,
    payload: EditMessagePayload,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    """
    Edit a buffered message's content before it's delivered.
    Useful for correcting messages or replacing with updated content.
    Only the original sender can edit their message.
    """
    sender_id = user.get("sub")
    
    # Verify the message exists and belongs to the sender
    meta_raw = await redis.get(f"message:meta:{message_id}")
    if not meta_raw:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Message not found in buffer"
        )
    
    meta = json.loads(meta_raw)
    
    # Verify sender owns this message
    if meta.get("sender_id") != sender_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only edit your own messages"
        )
    
    # Update payload and hash
    meta["payload_hash"] = payload.payload_hash
    await redis.set(f"message:meta:{message_id}", json.dumps(meta))
    await redis.set(f"message:payload:{message_id}", json.dumps(payload.encrypted_payload), ex=86400)
    
    return {
        "status": "edited",
        "message_id": message_id,
        "timestamp": meta.get("timestamp")
    }

@router.delete("/messages/{message_id}")
async def delete_buffered_message(
    message_id: str,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    """
    Delete a buffered message from the queue.
    Useful for freeing up buffer space without waiting for delivery.
    Only the original sender can delete their message.
    """
    sender_id = user.get("sub")
    
    # Verify the message exists and belongs to the sender
    meta_raw = await redis.get(f"message:meta:{message_id}")
    if not meta_raw:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Message not found in buffer"
        )
    
    meta = json.loads(meta_raw)
    
    # Verify sender owns this message
    if meta.get("sender_id") != sender_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only delete your own messages"
        )
    
    recipient_id = None
    # Find which recipient's queue this message is in
    all_recipients_queues = await redis.keys(f"queue:*")
    for queue_key in all_recipients_queues:
        if await redis.sismember(queue_key, message_id):
            recipient_id = queue_key.split(":")[-1]
            break
    
    # Delete the message
    if recipient_id:
        await redis.srem(f"queue:{recipient_id}", message_id)
    await redis.delete(f"message:meta:{message_id}")
    await redis.delete(f"message:payload:{message_id}")
    
    return {
        "status": "deleted",
        "message_id": message_id
    }