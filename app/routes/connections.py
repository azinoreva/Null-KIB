from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, model_validator
from redis.asyncio import Redis
from typing import Optional, List
import secrets, string, json

from sqlalchemy.ext.asyncio import AsyncSession

from app.database.db import get_db
from app.models.connections import (
    save_contact_drop,
    get_contact_drops,
)
from app.utility.auth import require_jwe_auth


router = APIRouter(tags=["connections"])


class Contact(BaseModel):
    """A contact to send to another user."""
    username: Optional[str] = Field(None, description="The name of the contact (aka nickname)", max_length=50)
    nickname: Optional[str] = Field(None, description="The nickname of the contact, alternative to username", max_length=50)
    title: str = Field(..., description="The title of the contact", max_length=100)
    
    @model_validator(mode="after")
    def check_username_or_nickname(self) -> "Contact":
        if not self.username and not self.nickname:
            raise ValueError("Either 'username' or 'nickname' must be provided")
        return self
    bio: str = Field(..., description="The bio of the contact", max_length=500)
    public_key: str = Field(..., description="The Ed25519 identity public key of the contact", max_length=128)
    avatar: Optional[str] = Field(None, description="The avatar of the contact", max_length=1000)
    recipient_id: str = Field(..., description="The user ID of the recipient this contact is for", max_length=36)


class SendContactRequest(BaseModel):
    """Payload for creating a shareable contact."""
    contact: Contact



@router.post("/drop_contact")
async def drop_contact(
    payload: Contact,
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    """Drop a contact directly into another user's inbox.

    Unlike /send_contact, this doesn't produce a shareable link — the
    contact is addressed straight to `recipient_id` and only that user
    can retrieve it via /check_contact.
    """
    sender_id = user["sub"]
    print(sender_id)

    if payload.recipient_id == sender_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="You can't drop a contact for yourself",
        )

    contact_data = {
        "nickname": payload.username or payload.nickname,
        "title": payload.title,
        "bio": payload.bio,
        "public_key": payload.public_key,
        "avatar": payload.avatar,
    }
    print(contact_data)
    print(payload.recipient_id)
    saved  = await save_contact_drop(db, payload.recipient_id, sender_id, contact_data, 30*24*3600)
    if saved:
        print("successfully saved")
    return {"message": "Contact dropped successfully"}


@router.post("/check_contact")
async def check_contact(
    user: dict = Depends(require_jwe_auth),
    db: AsyncSession = Depends(get_db),
):
    """Check the caller's inbox for any contacts left for them.

    Contacts remain in the server inbox until expiry, so clients can safely
    re-check and deduplicate against their local saved and pending contacts.
    """
    recipient_id = user["sub"]

    contacts = await get_contact_drops(db, recipient_id)
    return {"contacts": contacts}
