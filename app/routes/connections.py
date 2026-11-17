from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from redis.asyncio import Redis
from typing import Optional, List
import secrets, string, json

from sqlalchemy.ext.asyncio import AsyncSession

from app.database.db import get_db
from app.models.connections import (
    save_contact_drop,
    pop_contact_drops,
)
from app.utility.auth import require_jwe_auth


router = APIRouter(tags=["connections"])

# ---- Tunables ---------------------------------------------------------------
MIN_EXPIRY_SECONDS       = 600            # 10 minutes
MAX_EXPIRY_SECONDS       = 48 * 60 * 60   # 48 hours
DEFAULT_EXPIRY_SECONDS   = 10 * 60        # preserves previous 10-minute default
MAX_BRUTE_FORCE_DELAY    = 3600           # cap lockout at 1 hour
BRUTE_FORCE_WINDOW       = 3600           # attempt counter resets after 1h
SHAREABLE_CONTACT_TTL   = 60              # shareable contact links always expire after 60 seconds
# -----------------------------------------------------------------------------

class ServerClass(BaseModel):
    """servers user is attached to"""
    server_id: str = Field(..., description="The server id", max_length=20)
class Contact(BaseModel):
    """A contact to send to another user."""
    username: str = Field(..., description="The name of the contact", max_length=50)
    title: str = Field(..., description="The title of the contact", max_length=100)
    bio: str = Field(..., description="The bio of the contact", max_length=500)
    public_key: str = Field(..., description="The Ed25519 identity public key of the contact", max_length=128)
    avatar: Optional[str] = Field(None, description="The avatar of the contact", max_length=1000)
    


class SendContactRequest(BaseModel):
    """Payload for creating a shareable contact."""
    contact: Contact


class ContactKey(BaseModel):
    contact_key: str = Field(..., min_length=10, max_length=11)


# ---- Redis key helpers ------------------------------------------------------
def _data_key(key: str) -> str:      return f"contact:data:{key}"
def _owner_key(user_id: str) -> str: return f"contact:user:{user_id}"
def _lock_key(user_id: str) -> str:  return f"bruteforce:contact:lock:{user_id}"
def _count_key(user_id: str) -> str: return f"bruteforce:contact:count:{user_id}"


# ---- Brute-force helpers ----------------------------------------------------
async def _enforce_backoff(redis: Redis, user_id: str) -> None:
    """Raise 429 if the user is currently locked out."""
    ttl = await redis.ttl(_lock_key(user_id))
    if ttl and ttl > 0:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Too many failed attempts. Try again in {ttl} seconds.",
            headers={"Retry-After": str(ttl)},
        )


async def _record_failure(redis: Redis, user_id: str) -> None:
    """Increment the failure counter and apply exponential backoff."""
    count_key = _count_key(user_id)
    lock_key = _lock_key(user_id)

    attempts = await redis.incr(count_key)
    # Reset the counter window on every failure.
    await redis.expire(count_key, BRUTE_FORCE_WINDOW)

    # 1s, 2s, 4s, 8s, ... capped at MAX_BRUTE_FORCE_DELAY.
    delay = min(2 ** min(attempts - 1, 20), MAX_BRUTE_FORCE_DELAY)
    await redis.set(lock_key, "1", ex=delay)


async def _clear_failures(redis: Redis, user_id: str) -> None:
    await redis.delete(_lock_key(user_id), _count_key(user_id))


# ---- Atomic fetch-and-consume -----------------------------------------------
# Returns the payload and consumes it atomically, preventing repeated fetches.
FETCH_SCRIPT = """
local value = redis.call('GET', KEYS[1])
if not value then
    return nil
end
redis.call('DEL', KEYS[1])
return value
"""



# ---- Inbox (targeted drop) model ---------------------------------------------
class DropContactRequest(BaseModel):
    """Payload for dropping a contact directly into another user's inbox."""
    recipient_id: str = Field(..., description="The user ID of the recipient this contact is for", max_length=36)
    contact: Contact
    expires_in: Optional[int] = Field(
        None,
        ge=MIN_EXPIRY_SECONDS,
        le=MAX_EXPIRY_SECONDS,
        description="Seconds the drop stays live. Defaults to 10 minutes.",
    )


@router.post("/drop_contact")
async def drop_contact(
    payload: DropContactRequest,
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    """Drop a contact directly into another user's inbox.

    Unlike /send_contact, this doesn't produce a shareable link — the
    contact is addressed straight to `recipient_id` and only that user
    can retrieve it via /check_contact.
    """
    sender_id = user["sub"]

    if payload.recipient_id == sender_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You can't drop a contact for yourself",
        )

    contact_data = {
        "username": payload.contact.username,
        "title": payload.contact.title,
        "bio": payload.contact.bio,
        "public_key": payload.contact.public_key,
        "avatar": payload.contact.avatar,
    }

    await save_contact_drop(db, payload.recipient_id, sender_id, contact_data, payload.expires_in or DEFAULT_EXPIRY_SECONDS)

    return {"message": "Contact dropped successfully"}


@router.post("/check_contact")
async def check_contact(
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    """Check the caller's inbox for any contacts left for them.

    If anything is found, it's returned and the inbox is cleared in the
    same step (so a contact is delivered exactly once).
    """
    recipient_id = user["sub"]

    contacts = await pop_contact_drops(db, recipient_id)
    return {"contacts": contacts}
