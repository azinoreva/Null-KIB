import os
import json
import asyncio
import time
from typing import Optional, List
from uuid import uuid4
from app.utility.auth import require_jwe_auth
from fastapi import APIRouter, Depends, WebSocket, WebSocketDisconnect, HTTPException, status
from pydantic import BaseModel, Field
from app.utility._redis import get_redis_client
from redis.asyncio import Redis
from enum import Enum


router = APIRouter(prefix="", tags=["messages"])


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
    # Check the current number of updates the user has updated first then add a new one
    n = 0
    while await redis.get(f"user_updates:{user_id}_n{n}"):
        n += 1

    await redis.set(f"user_updates:{user_id}_n{n}", json.dumps(updates.new_encrypted_payload), ex=86400)
    
    return {
        "status": "updates_saved",
        "user_id": user_id
    }

class Status(BaseModel):
    user_ids: List[str] = Field(..., max_length=15, description="The user IDs to retrieve updates for")


class StatusUpdatesResponse(BaseModel):
    user_id: str
    updates: List[updatesModel] = Field(..., max_length=10000, description="The updates for the user")

@router.get("/updates")
async def get_user_updates(
    status: Status,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    """
    Retrieve other_users updates from the server.
    """

    updates = []
    for user_id in status.user_ids:
        n = 0
        while await redis.get(f"user_updates:{user_id}_n{n}"):
            updates.append(json.loads(await redis.get(f"user_updates:{user_id}_n{n}")))
            n += 1

    return {
        "status": "updates_retrieved",
        "updates": updates
    }

