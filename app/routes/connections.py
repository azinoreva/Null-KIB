from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from typing import Optional
from time import time
from uuid import uuid4
from enum import Enum
from cryptography.hazmat.primitives.asymmetric import ed25519
from app.utility.auth import require_jwe_auth
from app.utility.config import settings
from app.utility._redis import get_redis_client
from redis.asyncio import Redis
import json


router = APIRouter(prefix="/connections", tags=["connections"])

class Contact(BaseModel):
    """A contact to send to another user"""
    nickname: str = Field(..., description="The name of the contact", max_length=50)
    title: str = Field(..., description="The title of the contact", max_length=100)
    bio: str = Field(..., description="The bio of the contact", max_length=500)
    public_key: str = Field(..., description="The public key of the contact", max_length=128)
    avatar: Optional[str] = Field(None, description="The avatar of the contact", max_length=29000) 

# What happens here is that this can only be used once but expires after 10 minutes

@router.post("/send_contact")
async def send_contact(
    contact: Contact,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    "Send a contact to another user"
    key = str(uuid4())
    user_id = user["sub"]
    contact_data = {
        **contact.model_dump(),
        "contact_id": user_id,
        "server_id": settings.server_id
    }
    # before saving first check if the contact is already in the database
    already_saved = await redis.get(f"contact{user_id}")
    if already_saved:
        # Return the url for getting the contact
        return {"url": f"https://null.app/{settings.server_id}/c/{already_saved}"}
    # Save it if it was not there.
    await redis.set(key, json.dumps(contact_data), ex=600)
    await redis.set(f"contact{user_id}", key)

    return {"url": f"https://null.app/{settings.server_id}/c/{key}"}


@router.post("/get_contact")
async def get_contact(
    contact_key: str,
    user: dict = Depends(require_jwe_auth),
    redis: Redis = Depends(get_redis_client)
):
    "Get a contact from another user"
    contact = await redis.get(contact_key)
    if contact:
        return json.loads(contact)
    return {"error": "Contact not found"}