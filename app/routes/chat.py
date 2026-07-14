import os
import json
import asyncio
import time
from typing import Optional
from uuid import uuid4
from app.utility.auth import require_jwe_auth
from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect, HTTPException, status
from pydantic import BaseModel, Field
from app.utility._redis import get_redis_client
from redis.asyncio import Redis
from enum import Enum

router = APIRouter(prefix="", tags=["messages"])

def make_message_id():
    """Generate a unique message ID using UUID and timestamp."""
    return f"{uuid4().hex}_{int(time.time() * 1000)}"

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
    recipient_id: str = Field(..., max_length=36, description="The UUID of the recipient user")
    encrypted_payload: dict
    nonce: str  = Field(..., max_length=36) 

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
    Later add the fact that the user can decide that he doesnt want messages to be buffered so there should be a redis saved stuff on list.
    """
    sender_id = user.get("sub")
    
    # 0. Generate unique message_id: UUID + timestamp
    message_id = make_message_id()
    

    # 2. Check if recipient unexpectedly came back online right before hit
    is_online = await redis.exists(f"presence:{msg.recipient_id}")
    if is_online:
        # Fast-path fallback: Push it through the active connection channel instead
        live_packet = {
            "message_id": message_id,
            "sender_id": sender_id,
            "encrypted_payload": msg.encrypted_payload,
            "nonce": msg.nonce
        }
        success = await manager.route_live_packet(msg.recipient_id, live_packet)
        if success:
            return {"status": "rerouted_live", "message_id": message_id}

    # 3. Write semi-permanent metadata trace (required to render the delayed 'Null' layout frame)
    meta = {
        "sender_id": sender_id, 
        "message_id": message_id,
        "status": "queued",
        "timestamp": int(time.time() * 1000)
    }
    await redis.set(f"message:meta:{message_id}-{msg.recipient_id}", json.dumps(meta), ex=259200)  # 3 days for metadata retention
    
    # 4. Write payload with explicit Time-To-Live (86400 seconds = 24 hours)
    # Move this to database later. It should not sit here.
    await redis.set(f"message:payload:{message_id}-{sender_id}", json.dumps(msg.encrypted_payload), ex=86400)
    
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
    nonce: str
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
        meta_raw = await redis.get(f"message:meta:{msg_id}-{user_id}")
        # Now read meta_raw to get the sender_id for payload retrieval
        if meta_raw:
            meta = json.loads(meta_raw)
            sender_id = meta.get("sender_id")
            payload_raw = await redis.get(f"message:payload:{msg_id}-{sender_id}")
            if not payload_raw:
                # If payload is missing, remove the stale meta entry
                await redis.delete(f"message:meta:{msg_id}-{user_id}")
                await redis.srem(f"queue:{user_id}", msg_id)
                continue
            if payload_raw:
                payload = json.loads(payload_raw)
                messages.append(BufferedMessage(
                    message_id=msg_id,
                    sender_id=sender_id,
                    encrypted_payload=payload,
                    nonce=meta.get("nonce"),
                    status="queued"
                ))
                # Clear from buffer after successful retrieval
                await redis.srem(f"queue:{user_id}", msg_id)
                await redis.delete(f"message:meta:{msg_id}-{user_id}")
                await redis.delete(f"message:payload:{msg_id}-{sender_id}")

        
    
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

@router.get("/messages/queue/{recipient_id}")
async def check_message_queue(
    recipient_id: str,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    """
    Check all messages currently buffered for a recipient.
    Useful for clients to see queue status before attempting to add new messages.
    """
    # user_id = user.get("sub")  --- May use this later dont know yet
    # Retrieve all message IDs in the queue
    message_ids = await redis.smembers(f"queue:{recipient_id}")
    messages = []
    for msg_id in message_ids:
        messages.append(msg_id)

    
    return {
        "recipient_id": recipient_id,
        "can_add": len(messages) < 50
    }

class EditMessagePayload(BaseModel):
    encrypted_payload: dict
    message_id: str
    recipients_id: str

@router.put("/messages")
async def edit_buffered_message(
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
    
    # Check the recipients 
    # Verify the message exists and belongs to the sender - This should be normally done in a worker to reduce load. Leave here for now.
    meta_raw = await redis.get(f"message:meta:{payload.message_id}-{payload.recipients_id}")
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
    
    # Update payload and metadata
    await redis.set(f"message:meta:{payload.message_id}-{payload.recipients_id}", json.dumps(meta))
    await redis.set(f"message:payload:{payload.message_id}-{sender_id}", json.dumps(payload.encrypted_payload), ex=86400)
    
    return {
        "status": "edited",
        "message_id": payload.message_id,
        "timestamp": meta.get("timestamp")
    }
class RemovalModel(BaseModel):
    message_id: str
    recipient_id: str
@router.delete("/delete")
async def delete_buffered_message(
    removal: RemovalModel,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    """
    Delete a buffered message from the queue.
    Useful for freeing up buffer space without waiting for delivery.
    Only the original sender can delete their message.
    """
    sender_id = user.get("sub")
    message_id = removal.message_id
    recipient_id = removal.recipient_id
    
    # Verify the message exists and belongs to the sender
    meta_raw = await redis.get(f"message:meta:{message_id}-{recipient_id}")
    if not meta_raw:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Message not found in buffer"
        )
    
    # Verify sender owns this message this can be found from the payload itself so no need to do json-loads
    # Later when using database return the check using json.loads of the meta_raw to get the sender_id and compare with the current user_id
    payload_raw = await redis.get(f"message:payload:{message_id}-{sender_id}")
    if not payload_raw:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You can only delete your own messages"
        )
    
    # Delete the message
    await redis.srem(f"queue:{recipient_id}", message_id)
    await redis.delete(f"message:meta:{message_id}-{recipient_id}")
    await redis.delete(f"message:payload:{message_id}-{sender_id}")
    
    return {
        "status": "deleted",
        "message_id": message_id
    }

class updateType(Enum):
    GLOBAL = "global"
    PRIVATE = "private"
# if it is global it is sent to a feed of all users and if it is private it is sent to a specific user.
class updatesModel(BaseModel):
    update_type: updateType
    name: Optional[str] = Field(None, max_length=15, description="The name of the poster")
    new_encrypted_payload: str = Field(..., max_length=10000, description="The new encrypted payload to be saved for the user")

@router.post("/updates")
async def write_user_updates(
    updates: updatesModel,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    """
    Write user updates to the server for later retrieval.
    This can be used for things like status messages, profile changes, etc.
    """
    user_id = user.get("sub")
    
    # Store the updates in Redis with a 24-hour expiration
    await redis.set(f"user_updates:{user_id}", json.dumps(updates.new_encrypted_payload), ex=86400)
    
    return {
        "status": "updates_saved",
        "user_id": user_id
    }