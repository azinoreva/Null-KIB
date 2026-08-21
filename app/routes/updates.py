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